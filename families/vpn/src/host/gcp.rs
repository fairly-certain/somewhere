//! Cloud work VPN gateway GCP record inspection (`Step::CloudMachine` and
//! `vpn.observe.v1` infrastructure row). Matches `cli/internal/workvpn/gcp`.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_compute::ProcessRequest;

use crate::host::{NativeHostSteps, StepError};
use crate::setup::StepReading;

const GCLOUD_TIMEOUT: SignedDuration = SignedDuration::from_secs(45);

const LOGIN_MARKERS: &[&str] = &[
    "Reauthentication failed",
    "refreshing your current auth tokens",
    "gcloud auth login",
    "do not currently have an active account",
];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct GcpRecord {
    schema: u32,
    account: String,
    project: String,
    zone: String,
    machine_type: String,
    instance: String,
    disk: String,
    disk_type: String,
    disk_size_gb: u32,
    image_project: String,
    image_family: String,
    network: String,
    subnet: String,
    subnet_cidr: String,
    network_tier: String,
    can_ip_forward: bool,
    #[serde(default)]
    boot_disk_auto_delete: bool,
    external_ipv4: String,
    public_ingress: String,
    #[serde(default)]
    disk_id: String,
}

impl GcpRecord {
    fn validate(&self) -> Result<(), String> {
        if self.schema != 1 || !valid_project_id(&self.project) {
            return Err(
                "VPN record requires schema 1 and an explicit valid Google Cloud project ID".into(),
            );
        }
        let valid_account = {
            let trimmed = self.account.trim();
            if let Some((local, domain)) = trimmed.split_once('@') {
                !local.is_empty() && domain.contains('.') && !domain.contains(' ')
            } else {
                false
            }
        };
        let matches = valid_account
            && self.zone == "europe-west2-a"
            && self.machine_type == "e2-micro"
            && self.instance == "forge-work-vpn"
            && self.disk == "forge-work-vpn-boot"
            && self.disk_type == "pd-standard"
            && self.disk_size_gb == 10
            && self.image_project == "debian-cloud"
            && self.image_family == "debian-12"
            && self.network == "forge-work-vpn"
            && self.subnet == "forge-work-vpn"
            && self.subnet_cidr == "172.31.254.0/28"
            && self.network_tier == "STANDARD"
            && self.can_ip_forward
            && !self.boot_disk_auto_delete
            && self.external_ipv4 == "EPHEMERAL"
            && self.public_ingress == "DENY";
        if !matches {
            return Err(
                "VPN record differs from the supported GCP creation settings; review it before continuing"
                    .into(),
            );
        }
        Ok(())
    }
}

fn valid_project_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() >= 6
        && bytes.len() <= 30
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[derive(Debug, Deserialize)]
struct GcpDisk {
    #[serde(default)]
    name: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    zone: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(rename = "sizeGb", default)]
    size_gb: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    users: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct AttachedDisk {
    #[serde(default)]
    source: String,
    #[serde(default)]
    boot: bool,
    #[serde(default)]
    mode: String,
}

#[derive(Debug, Deserialize)]
struct AccessConfig {
    #[serde(rename = "networkTier", default)]
    network_tier: String,
}

#[derive(Debug, Deserialize)]
struct NetworkInterface {
    #[serde(default)]
    network: String,
    #[serde(default)]
    subnetwork: String,
    #[serde(rename = "accessConfigs", default)]
    access_configs: Vec<AccessConfig>,
}

#[derive(Debug, Default, Deserialize)]
struct Tags {
    #[serde(default)]
    items: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GcpInstance {
    #[serde(default)]
    name: String,
    #[serde(default)]
    zone: String,
    #[serde(default)]
    status: String,
    #[serde(rename = "machineType", default)]
    machine_type: String,
    #[serde(rename = "canIpForward", default)]
    can_ip_forward: bool,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    disks: Vec<AttachedDisk>,
    #[serde(rename = "networkInterfaces", default)]
    interfaces: Vec<NetworkInterface>,
    #[serde(default)]
    tags: Tags,
    #[serde(rename = "serviceAccounts", default)]
    service_accounts: Vec<Value>,
}

enum GcpFailure {
    LoginRequired,
    Other(String),
}

struct GcpStatus {
    project: String,
    zone: String,
    state: String,
    instance: Option<GcpInstance>,
    disk: Option<GcpDisk>,
}

impl GcpStatus {
    fn infrastructure_state(&self) -> &'static str {
        match self.state.as_str() {
            "absent" => "absent",
            "disk-retained" => "disk-retained",
            "PROVISIONING" | "STAGING" | "REPAIRING" => "starting",
            "RUNNING" => "running",
            "STOPPING" | "SUSPENDING" => "stopping",
            "TERMINATED" | "STOPPED" | "SUSPENDED" => "stopped",
            _ => "unknown",
        }
    }

    fn infrastructure_json(&self) -> Value {
        let mut out = json!({
            "provider": "gcp",
            "project": self.project,
            "zone": self.zone,
            "state": self.infrastructure_state(),
        });
        if let Some(vm) = &self.instance {
            out["provider_state"] = json!(vm.status);
            out["machine_type"] = json!(base_name(&vm.machine_type));
        }
        if let Some(disk) = &self.disk {
            out["disk"] = json!({"name": disk.name, "id": disk.id});
        }
        out
    }
}

fn owned(labels: &BTreeMap<String, String>) -> bool {
    labels.get("managed-by").map(String::as_str) == Some("forge")
        && labels.get("forge-component").map(String::as_str) == Some("work-vpn")
        && labels.get("forge-gateway").map(String::as_str) == Some("primary")
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

async fn run_gcloud(
    host: &NativeHostSteps,
    record: &GcpRecord,
    extra: &[&str],
) -> Result<Vec<u8>, GcpFailure> {
    let mut args: Vec<String> = extra.iter().map(|s| (*s).to_owned()).collect();
    args.push(format!("--account={}", record.account));
    args.push(format!("--project={}", record.project));
    args.push("--quiet".into());
    let output = host
        .runner
        .run(ProcessRequest {
            program: "gcloud".into(),
            args,
            stdin: None,
            timeout: GCLOUD_TIMEOUT,
            output_cap: 4 << 20,
        })
        .await
        .map_err(|e| GcpFailure::Other(format!("gcloud: {e}")))?;
    if output.status != 0 {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if LOGIN_MARKERS.iter().any(|m| stderr.contains(m)) {
            return Err(GcpFailure::LoginRequired);
        }
        let line = stderr
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("ERROR:"))
            .or_else(|| stderr.lines().map(str::trim).find(|l| !l.is_empty()))
            .unwrap_or("command failed");
        let cmd = extra.iter().take(3).copied().collect::<Vec<_>>().join(" ");
        return Err(GcpFailure::Other(format!("gcloud {cmd} failed: {line}")));
    }
    Ok(output.stdout)
}

async fn read_status(host: &NativeHostSteps) -> Result<GcpStatus, GcpFailure> {
    let path = host.gcp_record_path();
    let data = std::fs::read(&path).map_err(|e| {
        GcpFailure::Other(format!(
            "cannot read gateway record {}: {e}",
            path.display()
        ))
    })?;
    let record: GcpRecord = serde_json::from_slice(&data)
        .map_err(|e| GcpFailure::Other(format!("decode VPN record: {e}")))?;
    record.validate().map_err(GcpFailure::Other)?;

    let instances_raw = run_gcloud(
        host,
        &record,
        &[
            "compute",
            "instances",
            "list",
            "--format=json(name,id,zone,status,machineType,canIpForward,labels,disks,networkInterfaces,tags,serviceAccounts)",
        ],
    )
    .await?;
    let instances: Vec<GcpInstance> = serde_json::from_slice(&instances_raw)
        .map_err(|e| GcpFailure::Other(format!("decode gcloud instances: {e}")))?;

    let mut status = GcpStatus {
        project: record.project.clone(),
        zone: record.zone.clone(),
        state: "absent".into(),
        instance: None,
        disk: None,
    };
    for vm in instances {
        if vm.name != record.instance && !owned(&vm.labels) {
            continue;
        }
        if status.instance.is_some()
            || vm.name != record.instance
            || base_name(&vm.zone) != record.zone
            || !owned(&vm.labels)
        {
            return Err(GcpFailure::Other(
                "conflicting gateway VM name, labels or zone; refusing to adopt or create another VM"
                    .into(),
            ));
        }
        status.state = vm.status.clone();
        status.instance = Some(vm);
    }

    let disks_raw = run_gcloud(
        host,
        &record,
        &[
            "compute",
            "disks",
            "list",
            "--format=json(name,id,zone,type,sizeGb,labels,users)",
        ],
    )
    .await?;
    let disks: Vec<GcpDisk> = serde_json::from_slice(&disks_raw)
        .map_err(|e| GcpFailure::Other(format!("decode gcloud disks: {e}")))?;

    for disk in disks {
        if disk.name != record.disk && !owned(&disk.labels) {
            continue;
        }
        if status.disk.is_some()
            || disk.name != record.disk
            || base_name(&disk.zone) != record.zone
            || !owned(&disk.labels)
        {
            return Err(GcpFailure::Other(
                "conflicting gateway disk name, labels or zone; refusing to adopt another disk"
                    .into(),
            ));
        }
        if base_name(&disk.kind) != record.disk_type || disk.size_gb != "10" {
            return Err(GcpFailure::Other(
                "gateway boot disk must be 10 GB pd-standard".into(),
            ));
        }
        if !record.disk_id.is_empty() && disk.id != record.disk_id {
            return Err(GcpFailure::Other(
                "gateway disk identity changed; retained configuration requires review".into(),
            ));
        }
        status.disk = Some(disk);
    }

    if let Some(vm) = &status.instance {
        validate_instance(&record, vm, status.disk.as_ref()).map_err(GcpFailure::Other)?;
    } else if let Some(disk) = &status.disk {
        status.state = "disk-retained".into();
        if !disk.users.is_empty() {
            return Err(GcpFailure::Other(
                "retained gateway disk is already attached; refusing to force-attach it".into(),
            ));
        }
    }
    Ok(status)
}

fn validate_instance(
    record: &GcpRecord,
    vm: &GcpInstance,
    disk: Option<&GcpDisk>,
) -> Result<(), String> {
    let Some(disk) = disk else {
        return Err("gateway VM does not have exactly the expected retained boot disk".into());
    };
    if vm.disks.len() != 1
        || !vm.disks[0].boot
        || base_name(&vm.disks[0].source) != record.disk
        || vm.disks[0].mode != "READ_WRITE"
    {
        return Err("gateway VM does not have exactly the expected retained boot disk".into());
    }
    if disk.users.len() != 1 || base_name(&disk.users[0]) != record.instance {
        return Err("gateway boot disk attachment does not match its VM".into());
    }
    if base_name(&vm.machine_type) != record.machine_type
        || !vm.can_ip_forward
        || !vm.service_accounts.is_empty()
        || !vm.tags.items.iter().any(|t| t == &record.instance)
    {
        return Err(
            "gateway VM creation settings differ: expected e2-micro, IP forwarding, gateway tag and no service account"
                .into(),
        );
    }
    if vm.interfaces.len() != 1 {
        return Err("gateway VM must have one network interface".into());
    }
    let nic = &vm.interfaces[0];
    if base_name(&nic.network) != record.network
        || base_name(&nic.subnetwork) != record.subnet
        || nic.access_configs.len() != 1
        || nic.access_configs[0].network_tier != record.network_tier
    {
        return Err("gateway VM network settings differ from its creation record".into());
    }
    Ok(())
}

pub(crate) async fn check_cloud_machine(host: &NativeHostSteps) -> StepReading {
    match read_status(host).await {
        Ok(status) if status.infrastructure_state() == "running" => {
            StepReading::holds(format!("running in {}", status.zone))
        }
        Ok(status) => StepReading::lacks(status.infrastructure_state()),
        Err(GcpFailure::LoginRequired) => StepReading {
            holds: false,
            detail: "the Google Cloud login has expired or is missing".into(),
            fix: Some(json!({
                "kind": "login",
                "title": "Log in to Google Cloud",
                "account": "gcloud",
            })),
        },
        Err(GcpFailure::Other(msg)) => StepReading::lacks(msg),
    }
}

pub(crate) async fn machine_infrastructure(host: &NativeHostSteps) -> Result<Value, StepError> {
    match read_status(host).await {
        Ok(status) => Ok(status.infrastructure_json()),
        Err(GcpFailure::LoginRequired) => Err(StepError::Failed(
            "the Google Cloud login has expired or is missing".into(),
        )),
        Err(GcpFailure::Other(msg)) => Err(StepError::Failed(msg)),
    }
}
