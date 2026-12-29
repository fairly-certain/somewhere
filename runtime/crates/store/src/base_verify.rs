//! Base verification plans, boots, inspections, probes, releases, campaigns, and publications.

use rusqlite::params;
use sw_machined_core::wire::{
    ApplicationBaseHead, BaseCampaignMember, BaseCampaignRecord, BaseInspectionRecord,
    BaseProbeChallengeRecord, BaseProbeRecord, BasePublication, BaseVerificationBootRecord,
    BaseVerificationRecord, BaseVerificationReleaseRecord,
};

use crate::db::RegistryStore;
use crate::error::{StoreError, StoreResult, decode_json, encode_json, optional_row};

impl RegistryStore {
    /// Inserts or updates a `base_verifications` plan.
    pub fn upsert_base_verification(&self, plan: &BaseVerificationRecord) -> StoreResult<()> {
        let record = encode_json(plan)?;
        let first = plan.clones.first().ok_or_else(|| {
            StoreError::invalid(
                "invalid-verification-plan",
                "verification plan requires at least one clone",
            )
        })?;
        let second = plan.clones.get(1);
        self.with_write_tx(|tx| {
            let updated = tx.execute(
                "UPDATE base_verifications SET stage=?1, record=?2 WHERE id=?3",
                params![plan.stage, record, plan.id],
            )?;
            if updated == 0 {
                tx.execute(
                    "INSERT INTO base_verifications(id, generation_id, first_machine_id, first_root_id, \
                     second_machine_id, second_root_id, actor_uid, request_id, stage, record, storage_layout_id) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        plan.id,
                        plan.source.id,
                        first.machine.id,
                        first.root.id,
                        second.map(|c| c.machine.id.as_str()),
                        second.map(|c| c.root.id.as_str()),
                        plan.actor_uid,
                        plan.request_id,
                        plan.stage,
                        record,
                        plan.storage_layout_id,
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Reads one `base_verifications` plan by ID.
    pub fn get_base_verification(&self, id: &str) -> StoreResult<Option<BaseVerificationRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM base_verifications WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Inserts or updates a `base_verification_boots` record.
    pub fn upsert_base_verification_boot(
        &self,
        boot: &BaseVerificationBootRecord,
        storage_sha256: Option<&str>,
    ) -> StoreResult<()> {
        let record = encode_json(boot)?;
        self.with_write_tx(|tx| {
            let updated = tx.execute(
                "UPDATE base_verification_boots SET stage=?1, release_id=?2, record=?3 WHERE id=?4",
                params![boot.stage, boot.release_id, record, boot.id],
            )?;
            if updated == 0 {
                tx.execute(
                    "INSERT INTO base_verification_boots(id, plan_id, machine_id, root_id, attempt_id, \
                     actor_uid, request_id, stage, release_id, record, storage_sha256) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        boot.id,
                        boot.plan_id,
                        boot.clone.machine.id,
                        boot.clone.root.id,
                        boot.attempt_id,
                        boot.actor_uid,
                        boot.request_id,
                        boot.stage,
                        boot.release_id,
                        record,
                        storage_sha256,
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Inserts or updates a `base_inspections` record.
    pub fn upsert_base_inspection(&self, insp: &BaseInspectionRecord) -> StoreResult<()> {
        let record = encode_json(insp)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO base_inspections(id, boot_id, actor_uid, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![insp.id, insp.boot_id, insp.actor_uid, insp.stage, record],
            )?;
            Ok(())
        })
    }

    /// Stores a `base_probe_challenges` record.
    pub fn put_base_probe_challenge(
        &self,
        plan_id: &str,
        challenge: &BaseProbeChallengeRecord,
    ) -> StoreResult<()> {
        let record = encode_json(challenge)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO base_probe_challenges(plan_id, actor_uid, record) VALUES(?1, ?2, ?3) \
                 ON CONFLICT(plan_id) DO NOTHING",
                params![plan_id, challenge.actor_uid, record],
            )?;
            Ok(())
        })
    }

    /// Inserts or updates a `base_probes` record.
    pub fn upsert_base_probe(
        &self,
        probe: &BaseProbeRecord,
        plan_id: &str,
        machine_id: &str,
        phase: &str,
    ) -> StoreResult<()> {
        let record = encode_json(probe)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO base_probes(id, boot_id, plan_id, machine_id, inspection_id, predecessor_id, actor_uid, phase, stage, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
                 ON CONFLICT(id) DO UPDATE SET stage=excluded.stage, record=excluded.record",
                params![
                    probe.id,
                    probe.boot_id,
                    plan_id,
                    machine_id,
                    probe.inspection_id,
                    probe.predecessor_id,
                    probe.actor_uid,
                    phase,
                    probe.stage,
                    record,
                ],
            )?;
            Ok(())
        })
    }

    /// Inserts a `base_verification_releases` record.
    pub fn insert_base_verification_release(
        &self,
        release: &BaseVerificationReleaseRecord,
    ) -> StoreResult<()> {
        let record = encode_json(release)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO base_verification_releases(id, boot_id, probe_id, actor_uid, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    release.id,
                    release.boot_id,
                    release.probe_id,
                    release.actor_uid,
                    record
                ],
            )?;
            Ok(())
        })
    }

    /// Inserts a `base_campaigns` certificate and its campaign or local-gate members.
    pub fn insert_base_campaign(
        &self,
        campaign: &BaseCampaignRecord,
        local_gate_member: Option<&BaseCampaignMember>,
    ) -> StoreResult<()> {
        let record = encode_json(campaign)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO base_campaigns(id, plan_id, candidate_id, storage_layout_id, actor_uid, request_id, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    campaign.id,
                    campaign.plan_id,
                    campaign.candidate_id,
                    campaign.storage_layout_id,
                    campaign.actor_uid,
                    campaign.request_id,
                    record,
                ],
            )?;
            if let Some(m) = local_gate_member {
                tx.execute(
                    "INSERT INTO base_local_gate_members(campaign_id, machine_id, layout_id, write_probe_id, write_release_id, evidence_sha256) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        campaign.id,
                        m.machine_id,
                        m.layout_id,
                        m.write_probe_id,
                        m.write_release_id,
                        m.evidence_sha256,
                    ],
                )?;
            } else {
                for (pos, m) in campaign.members.iter().enumerate() {
                    let pos_i32 = i32::try_from(pos).unwrap_or(0);
                    tx.execute(
                        "INSERT INTO base_campaign_members(campaign_id, position, machine_id, layout_id, \
                         write_probe_id, persist_probe_id, write_release_id, persist_release_id, evidence_sha256) \
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        params![
                            campaign.id,
                            pos_i32,
                            m.machine_id,
                            m.layout_id,
                            m.write_probe_id,
                            m.persist_probe_id,
                            m.write_release_id,
                            m.persist_release_id,
                            m.evidence_sha256,
                        ],
                    )?;
                }
            }
            Ok(())
        })
    }

    /// Reads one `base_campaigns` record by ID.
    pub fn get_base_campaign(&self, id: &str) -> StoreResult<Option<BaseCampaignRecord>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM base_campaigns WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Publishes an `application_base_publications` row and moves `application_base_head`.
    pub fn publish_application_base(
        &self,
        publication: &BasePublication,
        candidate_id: &str,
        campaign_id: &str,
        previous_id: Option<&str>,
        request_id: &str,
    ) -> StoreResult<()> {
        let record = encode_json(publication)?;
        self.with_write_tx(|tx| {
            tx.execute(
                "INSERT INTO application_base_publications(id, candidate_id, campaign_id, previous_id, actor_uid, request_id, record) \
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    publication.id,
                    candidate_id,
                    campaign_id,
                    previous_id,
                    publication.actor_uid,
                    request_id,
                    record,
                ],
            )?;
            tx.execute(
                "INSERT INTO application_base_head(slot, publication_id) VALUES(1, ?1) \
                 ON CONFLICT(slot) DO UPDATE SET publication_id=excluded.publication_id",
                [&publication.id],
            )?;
            Ok(())
        })
    }

    /// Reads one `application_base_publications` record by ID.
    pub fn get_base_publication(&self, id: &str) -> StoreResult<Option<BasePublication>> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT record FROM application_base_publications WHERE id=?1",
                [id],
                |r| r.get(0),
            ))?;
            raw.map(|b| decode_json(&b)).transpose()
        })
    }

    /// Lists all `application_base_publications` ordered by ID.
    pub fn list_base_publications(&self) -> StoreResult<Vec<BasePublication>> {
        self.with_reader(|conn| {
            let mut stmt =
                conn.prepare("SELECT record FROM application_base_publications ORDER BY id")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(decode_json(&row?)?);
            }
            Ok(out)
        })
    }

    /// Reads the current `application_base_head` publication, if any.
    pub fn current_application_base(&self) -> StoreResult<ApplicationBaseHead> {
        self.with_reader(|conn| {
            let raw: Option<Vec<u8>> = optional_row(conn.query_row(
                "SELECT p.record FROM application_base_head h \
                 JOIN application_base_publications p ON p.id=h.publication_id \
                 WHERE h.slot=1",
                [],
                |r| r.get(0),
            ))?;
            let publication = raw.map(|b| decode_json(&b)).transpose()?;
            Ok(ApplicationBaseHead { publication })
        })
    }
}
