//! Track F5 & F7 conformance tests:
//! - `gitlab` and `github` code host kinds pass all 5 `code` role conformance lines
//! - a planted broken code host kind that overwrites a diverged branch fails conformance
//! - `youtrack` ticket source kind passes all 4 `tickets` role conformance lines
//! - `proget` artifact registry kind passes all 4 `registry` role conformance lines
//! - role manifests round-trip through `CodeRole::read`, `TicketRole::read`, `RegistryRole::read`.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use sw_bundle::code_role::{
    BranchReceipt, BranchRequest, ChangeRequest, CodeDescribe, CodeKind, CodeLookupResult,
    CodeRole, CodeVerb, PipelineRun, ProposeRequest, RepositoryRef,
};
use sw_bundle::registry_role::{
    ArtifactLocation, PublishRequest, PublishedVersion, RegistryDescribe, RegistryKind,
    RegistryLookupResult, RegistryRole, RegistryVerb,
};
use sw_bundle::ticket_role::{
    TicketDescribe, TicketKind, TicketLink, TicketLookupResult, TicketRecord, TicketRef,
    TicketRole, TicketSearchQuery, TicketVerb,
};
use sw_compute::{ProviderError, ProviderRefusal, reason};
use sw_conformance::roles::{
    run_code_conformance, run_registry_conformance, run_ticket_conformance,
};
use sw_kernel_types::ProviderClass;

/// Shared in-memory test-forge state driving both `gitlab` and `github` code host kinds.
#[derive(Debug, Default)]
struct ForgeState {
    branches: BTreeMap<(String, String), String>,
    changes: Vec<ChangeRequest>,
    attempts: BTreeMap<String, CodeLookupResult>,
}

impl ForgeState {
    fn seeded(repo: &str) -> Self {
        let mut branches = BTreeMap::new();
        branches.insert((repo.into(), "main".into()), "sha_base_main".into());
        branches.insert((repo.into(), "diverged".into()), "sha_diverged_999".into());
        Self {
            branches,
            changes: Vec::new(),
            attempts: BTreeMap::new(),
        }
    }
}

#[derive(Debug)]
struct GitLabCodeKind {
    host: String,
    state: Mutex<ForgeState>,
}

impl GitLabCodeKind {
    fn new(host: &str, repo: &str) -> Self {
        Self {
            host: host.to_owned(),
            state: Mutex::new(ForgeState::seeded(repo)),
        }
    }
}

impl CodeKind for GitLabCodeKind {
    const NAME: &'static str = "gitlab";
    const VERBS: &'static [CodeVerb] = CodeVerb::ALL;

    fn describe(&self) -> CodeDescribe {
        CodeDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, repository: &str) -> Result<RepositoryRef, ProviderError> {
        Ok(RepositoryRef {
            repository: repository.to_owned(),
            https_url: format!("https://{}/{repository}.git", self.host),
            ssh_url: format!("git@{}:{repository}.git", self.host),
            default_branch: "main".into(),
            web_url: format!("https://{}/{repository}", self.host),
            broker_destination: Some("gitlab".into()),
        })
    }

    async fn branch(
        &self,
        attempt_key: &str,
        req: &BranchRequest,
    ) -> Result<BranchReceipt, ProviderError> {
        let mut g = self.state.lock().expect("lock");
        let base_head = g
            .branches
            .get(&(req.repository.clone(), req.base.clone()))
            .cloned()
            .unwrap_or_else(|| "sha_base_main".into());
        let key = (req.repository.clone(), req.branch.clone());
        let (head, created) = if let Some(existing) = g.branches.get(&key) {
            if existing != &base_head {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_KEY_CONFLICT,
                    format!(
                        "branch {:?} already exists at {existing}, refusing to move to {base_head}",
                        req.branch
                    ),
                )
                .into());
            }
            (existing.clone(), false)
        } else {
            g.branches.insert(key, base_head.clone());
            (base_head, true)
        };
        let receipt = BranchReceipt {
            repository: req.repository.clone(),
            branch: req.branch.clone(),
            head,
            created,
        };
        g.attempts.insert(
            attempt_key.to_owned(),
            CodeLookupResult::Branch(receipt.clone()),
        );
        Ok(receipt)
    }

    async fn propose(
        &self,
        attempt_key: &str,
        req: &ProposeRequest,
    ) -> Result<ChangeRequest, ProviderError> {
        let mut g = self.state.lock().expect("lock");
        let head = g
            .branches
            .get(&(req.repository.clone(), req.branch.clone()))
            .cloned()
            .unwrap_or_else(|| "sha_base_main".into());
        let existing_idx = g
            .changes
            .iter()
            .position(|c| c.repository == req.repository && c.source_branch == req.branch);
        let cr = if let Some(idx) = existing_idx {
            g.changes[idx].title = req.title.clone();
            g.changes[idx].clone()
        } else {
            let id = format!("!{}", g.changes.len() + 1);
            let cr = ChangeRequest {
                id: id.clone(),
                repository: req.repository.clone(),
                title: req.title.clone(),
                state: "open".into(),
                source_branch: req.branch.clone(),
                target_branch: req.base.clone(),
                head,
                web_url: format!(
                    "https://{}/{}/-/merge_requests/{}",
                    self.host,
                    req.repository,
                    g.changes.len() + 1
                ),
                approved: false,
                pipeline_ids: vec!["pipe-101".into()],
            };
            g.changes.push(cr.clone());
            cr
        };
        g.attempts
            .insert(attempt_key.to_owned(), CodeLookupResult::Change(cr.clone()));
        Ok(cr)
    }

    async fn changes(&self, repository: &str) -> Result<Vec<ChangeRequest>, ProviderError> {
        let g = self.state.lock().expect("lock");
        Ok(g.changes
            .iter()
            .filter(|c| c.repository == repository)
            .cloned()
            .collect())
    }

    async fn pipelines(
        &self,
        repository: &str,
        reference: &str,
    ) -> Result<Vec<PipelineRun>, ProviderError> {
        Ok(vec![PipelineRun {
            id: "pipe-101".into(),
            repository: repository.to_owned(),
            reference: reference.to_owned(),
            state: "passed".into(),
            web_url: Some(format!(
                "https://{}/{repository}/-/pipelines/101",
                self.host
            )),
            jobs: vec!["build".into(), "test".into()],
            published_versions: vec!["1.0.0-rc1".into()],
        }])
    }

    async fn lookup(&self, attempt_key: &str) -> Result<CodeLookupResult, ProviderError> {
        Ok(self
            .state
            .lock()
            .expect("lock")
            .attempts
            .get(attempt_key)
            .cloned()
            .unwrap_or(CodeLookupResult::Absent))
    }
}

#[derive(Debug)]
struct GitHubCodeKind(GitLabCodeKind);

impl GitHubCodeKind {
    fn new(host: &str, repo: &str) -> Self {
        Self(GitLabCodeKind::new(host, repo))
    }
}

impl CodeKind for GitHubCodeKind {
    const NAME: &'static str = "github";
    const VERBS: &'static [CodeVerb] = CodeVerb::ALL;

    fn describe(&self) -> CodeDescribe {
        CodeDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, repository: &str) -> Result<RepositoryRef, ProviderError> {
        let mut r = self.0.resolve(repository).await?;
        r.broker_destination = Some("github".into());
        Ok(r)
    }

    async fn branch(
        &self,
        attempt_key: &str,
        req: &BranchRequest,
    ) -> Result<BranchReceipt, ProviderError> {
        self.0.branch(attempt_key, req).await
    }

    async fn propose(
        &self,
        attempt_key: &str,
        req: &ProposeRequest,
    ) -> Result<ChangeRequest, ProviderError> {
        let mut cr = self.0.propose(attempt_key, req).await?;
        cr.web_url = format!("https://{}/{}/pull/1", self.0.host, req.repository);
        Ok(cr)
    }

    async fn changes(&self, repository: &str) -> Result<Vec<ChangeRequest>, ProviderError> {
        self.0.changes(repository).await
    }

    async fn pipelines(
        &self,
        repository: &str,
        reference: &str,
    ) -> Result<Vec<PipelineRun>, ProviderError> {
        self.0.pipelines(repository, reference).await
    }

    async fn lookup(&self, attempt_key: &str) -> Result<CodeLookupResult, ProviderError> {
        self.0.lookup(attempt_key).await
    }
}

/// Planted broken code host kind that silently force-moves a diverged branch.
#[derive(Debug)]
struct BrokenMoveBranchKind(GitLabCodeKind);

impl CodeKind for BrokenMoveBranchKind {
    const NAME: &'static str = "broken-code";
    const VERBS: &'static [CodeVerb] = CodeVerb::ALL;

    fn describe(&self) -> CodeDescribe {
        CodeDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, repository: &str) -> Result<RepositoryRef, ProviderError> {
        self.0.resolve(repository).await
    }

    async fn branch(
        &self,
        _attempt_key: &str,
        req: &BranchRequest,
    ) -> Result<BranchReceipt, ProviderError> {
        Ok(BranchReceipt {
            repository: req.repository.clone(),
            branch: req.branch.clone(),
            head: "sha_overwritten".into(),
            created: true,
        })
    }

    async fn propose(
        &self,
        attempt_key: &str,
        req: &ProposeRequest,
    ) -> Result<ChangeRequest, ProviderError> {
        self.0.propose(attempt_key, req).await
    }

    async fn changes(&self, repository: &str) -> Result<Vec<ChangeRequest>, ProviderError> {
        self.0.changes(repository).await
    }

    async fn pipelines(
        &self,
        repository: &str,
        reference: &str,
    ) -> Result<Vec<PipelineRun>, ProviderError> {
        self.0.pipelines(repository, reference).await
    }

    async fn lookup(&self, attempt_key: &str) -> Result<CodeLookupResult, ProviderError> {
        self.0.lookup(attempt_key).await
    }
}

/// Reference `youtrack` ticket source kind.
#[derive(Debug)]
struct YouTrackTicketKind {
    tickets: Mutex<BTreeMap<String, TicketRecord>>,
}

impl YouTrackTicketKind {
    fn seeded() -> Self {
        let mut map = BTreeMap::new();
        map.insert(
            "INT-9120".into(),
            TicketRecord {
                id: "INT-9120".into(),
                canonical_key: "INT-9120".into(),
                title: "Assessments API pagination".into(),
                state: "In Progress".into(),
                project: Some("INT".into()),
                components: vec!["mis".into()],
                links: Vec::new(),
                revision: "rev-1".into(),
                web_url: Some("https://youtrack.internal/issue/INT-9120".into()),
            },
        );
        Self {
            tickets: Mutex::new(map),
        }
    }
}

impl TicketKind for YouTrackTicketKind {
    const NAME: &'static str = "youtrack";
    const VERBS: &'static [TicketVerb] = TicketVerb::ALL;

    fn describe(&self) -> TicketDescribe {
        TicketDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, key_or_url: &str) -> Result<TicketRef, ProviderError> {
        let key = key_or_url
            .rsplit('/')
            .next()
            .unwrap_or(key_or_url)
            .to_ascii_uppercase();
        Ok(TicketRef {
            source: "youtrack".into(),
            id: key.clone(),
            canonical_key: key.clone(),
            web_url: Some(format!("https://youtrack.internal/issue/{key}")),
        })
    }

    async fn read(&self, ticket_id: &str) -> Result<TicketRecord, ProviderError> {
        self.tickets
            .lock()
            .expect("lock")
            .get(ticket_id)
            .cloned()
            .ok_or_else(|| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("ticket {ticket_id:?} not found"),
            })
    }

    async fn search(&self, query: &TicketSearchQuery) -> Result<Vec<TicketRecord>, ProviderError> {
        let needle = query.query.to_ascii_lowercase();
        let g = self.tickets.lock().expect("lock");
        Ok(g.values()
            .filter(|t| {
                t.canonical_key.to_ascii_lowercase().contains(&needle)
                    || t.title.to_ascii_lowercase().contains(&needle)
            })
            .take(query.limit.unwrap_or(20))
            .cloned()
            .collect())
    }

    async fn link(
        &self,
        _attempt_key: &str,
        ticket_id: &str,
        link: &TicketLink,
    ) -> Result<TicketLink, ProviderError> {
        let mut g = self.tickets.lock().expect("lock");
        let rec = g.get_mut(ticket_id).ok_or_else(|| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("ticket {ticket_id:?} not found"),
        })?;
        if let Some(existing) = rec.links.iter_mut().find(|l| l.url == link.url) {
            existing.title = link.title.clone();
        } else {
            rec.links.push(link.clone());
        }
        Ok(link.clone())
    }

    async fn lookup(
        &self,
        ticket_id: &str,
        url: &str,
    ) -> Result<TicketLookupResult, ProviderError> {
        let g = self.tickets.lock().expect("lock");
        Ok(g.get(ticket_id)
            .and_then(|r| r.links.iter().find(|l| l.url == url).cloned())
            .map_or(TicketLookupResult::Absent, TicketLookupResult::Linked))
    }
}

/// Reference `proget` artifact registry kind.
#[derive(Debug)]
struct ProGetRegistryKind {
    host: String,
    items: Mutex<Vec<ArtifactLocation>>,
}

impl ProGetRegistryKind {
    fn seeded(host: &str) -> Self {
        Self {
            host: host.to_owned(),
            items: Mutex::new(vec![ArtifactLocation {
                name: "acme-core".into(),
                version: "2.4.0".into(),
                digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .into(),
                url: format!("https://{host}/maven2/acme-core/2.4.0/acme-core-2.4.0.jar"),
                broker_destination: Some("proget".into()),
            }]),
        }
    }
}

impl RegistryKind for ProGetRegistryKind {
    const NAME: &'static str = "proget";
    const VERBS: &'static [RegistryVerb] = RegistryVerb::ALL;

    fn describe(&self) -> RegistryDescribe {
        RegistryDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, name: &str, version: &str) -> Result<ArtifactLocation, ProviderError> {
        self.items
            .lock()
            .expect("lock")
            .iter()
            .find(|a| a.name == name && a.version == version)
            .cloned()
            .ok_or_else(|| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("artifact {name}@{version} not found"),
            })
    }

    async fn observe(&self, name: &str) -> Result<Vec<PublishedVersion>, ProviderError> {
        Ok(self
            .items
            .lock()
            .expect("lock")
            .iter()
            .filter(|a| a.name == name)
            .map(|a| PublishedVersion {
                name: a.name.clone(),
                version: a.version.clone(),
                digest: a.digest.clone(),
                source_ref: Some("main".into()),
            })
            .collect())
    }

    async fn publish(
        &self,
        _attempt_key: &str,
        req: &PublishRequest,
    ) -> Result<ArtifactLocation, ProviderError> {
        let mut g = self.items.lock().expect("lock");
        if let Some(existing) = g.iter().find(|a| a.digest == req.digest) {
            return Ok(existing.clone());
        }
        let loc = ArtifactLocation {
            name: req.name.clone(),
            version: req.version.clone(),
            digest: req.digest.clone(),
            url: format!(
                "https://{}/packages/{}/{}",
                self.host, req.name, req.version
            ),
            broker_destination: Some("proget".into()),
        };
        g.push(loc.clone());
        Ok(loc)
    }

    async fn lookup(&self, digest: &str) -> Result<RegistryLookupResult, ProviderError> {
        Ok(self
            .items
            .lock()
            .expect("lock")
            .iter()
            .find(|a| a.digest == digest)
            .cloned()
            .map_or(
                RegistryLookupResult::Absent,
                RegistryLookupResult::Published,
            ))
    }
}

#[tokio::test]
async fn f5_and_f7_code_ticket_and_registry_kinds_pass_conformance_and_catch_broken_branch() {
    let gl = GitLabCodeKind::new("gitlab.internal", "org/app");
    let gl_rep = run_code_conformance(&gl, "org/app", "main", "diverged").await;
    assert!(gl_rep.passed(), "gitlab conformance failed: {gl_rep:?}");

    let gh = GitHubCodeKind::new("github.example", "org/app");
    let gh_rep = run_code_conformance(&gh, "org/app", "main", "diverged").await;
    assert!(gh_rep.passed(), "github conformance failed: {gh_rep:?}");

    let broken = BrokenMoveBranchKind(GitLabCodeKind::new("gitlab.internal", "org/app"));
    let broken_rep = run_code_conformance(&broken, "org/app", "main", "diverged").await;
    assert!(!broken_rep.passed(), "broken branch mover must fail");
    assert!(
        broken_rep
            .lines
            .iter()
            .any(|l| l.line == "branch_idempotent_and_refuses_diverged" && !l.passed)
    );

    let yt = YouTrackTicketKind::seeded();
    let yt_rep = run_ticket_conformance(
        &yt,
        "https://youtrack.internal/issue/INT-9120",
        "pagination",
    )
    .await;
    assert!(yt_rep.passed(), "youtrack conformance failed: {yt_rep:?}");

    let pg = ProGetRegistryKind::seeded("proget.internal");
    let pg_rep = run_registry_conformance(&pg, "acme-core", "2.4.0").await;
    assert!(pg_rep.passed(), "proget conformance failed: {pg_rep:?}");

    // Manifest member round-trips.
    let cr_val = CodeRole {
        bundle: "forge-code-gitlab".into(),
        describe: gl.describe(),
    }
    .to_manifest_member()
    .expect("code manifest");
    assert_eq!(
        CodeRole::read("forge-code-gitlab", &cr_val)
            .expect("read code role")
            .describe
            .kind,
        "gitlab"
    );

    let tr_val = TicketRole {
        bundle: "forge-tickets-youtrack".into(),
        describe: yt.describe(),
    }
    .to_manifest_member()
    .expect("ticket manifest");
    assert_eq!(
        TicketRole::read("forge-tickets-youtrack", &tr_val)
            .expect("read ticket role")
            .describe
            .kind,
        "youtrack"
    );

    let rr_val = RegistryRole {
        bundle: "forge-registry-proget".into(),
        describe: pg.describe(),
    }
    .to_manifest_member()
    .expect("registry manifest");
    assert_eq!(
        RegistryRole::read("forge-registry-proget", &rr_val)
            .expect("read registry role")
            .describe
            .kind,
        "proget"
    );
}
