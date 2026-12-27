//! Live liveness verification and relay-port reconciliation for `MobileBindingKind`.

use sw_bundle::network_role::{GuestRunner, NetworkVerifyRequest, ServiceTarget, VerifyRow};
use sw_compute::ProviderError;

use super::super::{check_carries, verify_from_guest};
use super::MobileBindingKind;
use super::wire::{
    LivenessReport, all_rows_false, format_blocked_reason, output_stderr, parse_route_detail,
    validate_loopback_services,
};

impl MobileBindingKind {
    pub(super) async fn verify_inner(
        &self,
        request: &NetworkVerifyRequest,
        guest: &dyn GuestRunner,
    ) -> Result<Vec<VerifyRow>, ProviderError> {
        check_carries(&Self::carries(), &request.services)?;
        validate_loopback_services(&request.services)?;

        let _guest_guard = self.guest_locks.lock(&request.guest).await;

        if self.boot_id.is_empty() {
            return Ok(all_rows_false(
                &request.services,
                "expected boot_id is not configured",
            ));
        }

        let argv = vec![self.helper.clone(), "liveness".into()];
        let out = guest.run_in_guest(&request.guest, &argv).await?;
        if !out.succeeded() {
            let stderr = output_stderr(&out.stderr);
            let msg = if stderr.is_empty() {
                format!("liveness exited {}", out.status)
            } else {
                format!("liveness exited {}: {stderr}", out.status)
            };
            return Ok(all_rows_false(&request.services, &msg));
        }

        let report: LivenessReport = match serde_json::from_slice(&out.stdout) {
            Ok(parsed) => parsed,
            Err(err) => {
                return Ok(all_rows_false(
                    &request.services,
                    &format!("invalid liveness JSON: {err}"),
                ));
            }
        };

        if !report.transport_ok {
            return Ok(all_rows_false(
                &request.services,
                "liveness reported transport_ok=false",
            ));
        }
        if !report.boot_ok {
            return Ok(all_rows_false(
                &request.services,
                "liveness reported boot_ok=false",
            ));
        }
        if report.boot_id != self.boot_id {
            return Ok(all_rows_false(
                &request.services,
                &format!(
                    "liveness boot_id mismatch: expected {}, got {}",
                    self.boot_id, report.boot_id
                ),
            ));
        }

        let mut rows: Vec<Option<VerifyRow>> = vec![None; request.services.len()];
        let mut ok_indices = Vec::new();
        let mut ok_probe_services = Vec::new();

        for (idx, svc) in request.services.iter().enumerate() {
            let Some(entry) = report.routes.iter().find(|r| r.remote_port == svc.port) else {
                rows[idx] = Some(VerifyRow {
                    service: svc.service.clone(),
                    protocol: svc.protocol.clone(),
                    dns: svc.dns.clone(),
                    holds: false,
                    evidence: format!("route missing for tcp:{} in liveness report", svc.port),
                });
                continue;
            };
            if entry.remote_port != svc.port || entry.local_port != svc.port {
                rows[idx] = Some(VerifyRow {
                    service: svc.service.clone(),
                    protocol: svc.protocol.clone(),
                    dns: svc.dns.clone(),
                    holds: false,
                    evidence: format!(
                        "route tcp:{} port mismatch: expected remote={} local={}, got remote={} local={}",
                        svc.port, svc.port, svc.port, entry.remote_port, entry.local_port
                    ),
                });
                continue;
            }
            if !entry.active || entry.status != "ok" {
                rows[idx] = Some(VerifyRow {
                    service: svc.service.clone(),
                    protocol: svc.protocol.clone(),
                    dns: svc.dns.clone(),
                    holds: false,
                    evidence: format_blocked_reason(svc.port, entry),
                });
                continue;
            }
            match entry.boot_id.as_deref() {
                Some(b) if !b.is_empty() && b == self.boot_id => {}
                Some("") => {
                    rows[idx] = Some(VerifyRow {
                        service: svc.service.clone(),
                        protocol: svc.protocol.clone(),
                        dns: svc.dns.clone(),
                        holds: false,
                        evidence: format!(
                            "route tcp:{} missing boot_id (expected {})",
                            svc.port, self.boot_id
                        ),
                    });
                    continue;
                }
                Some(b) => {
                    rows[idx] = Some(VerifyRow {
                        service: svc.service.clone(),
                        protocol: svc.protocol.clone(),
                        dns: svc.dns.clone(),
                        holds: false,
                        evidence: format!(
                            "route tcp:{} boot_id mismatch: expected {}, got {b}",
                            svc.port, self.boot_id
                        ),
                    });
                    continue;
                }
                None => {
                    rows[idx] = Some(VerifyRow {
                        service: svc.service.clone(),
                        protocol: svc.protocol.clone(),
                        dns: svc.dns.clone(),
                        holds: false,
                        evidence: format!(
                            "route tcp:{} omitted boot_id (expected {})",
                            svc.port, self.boot_id
                        ),
                    });
                    continue;
                }
            }

            let observed_relay = entry.relay_port;
            let observed_owner = entry.owner.as_deref();
            self.ledger.update_where(|res| {
                let Some(mut detail) = parse_route_detail(res) else {
                    return false;
                };
                if detail.guest != request.guest
                    || detail.remote_port != svc.port
                    || detail.boot_id != self.boot_id
                {
                    return false;
                }
                if observed_owner.is_some_and(|owner| owner != res.owner_attempt) {
                    return false;
                }
                if detail.relay_port == observed_relay && !detail.unconfirmed {
                    return false;
                }
                let relay_suffix =
                    observed_relay.map_or_else(|| "direct".to_owned(), |rp| rp.to_string());
                detail.relay_port = observed_relay;
                detail.unconfirmed = false;
                res.id = format!("{}:{}:{relay_suffix}", request.guest, svc.port);
                if let Ok(encoded) = serde_json::to_string(&detail) {
                    res.detail = Some(encoded);
                }
                true
            });

            ok_indices.push(idx);
            ok_probe_services.push(ServiceTarget {
                service: svc.service.clone(),
                host: "127.0.0.1".into(),
                port: svc.port,
                protocol: svc.protocol.clone(),
                dns: svc.dns.clone(),
            });
        }

        if !ok_probe_services.is_empty() {
            let probe_rows = verify_from_guest(&request.guest, &ok_probe_services, guest).await?;
            for (idx, mut probe_row) in ok_indices.into_iter().zip(probe_rows) {
                let port = request.services[idx].port;
                probe_row.evidence = format!(
                    "liveness checked Android reverse binding + relay for tcp:{port} (boot_id={}); guest probe checked sandbox loopback target: {}",
                    self.boot_id, probe_row.evidence
                );
                rows[idx] = Some(probe_row);
            }
        }

        Ok(rows.into_iter().flatten().collect())
    }
}
