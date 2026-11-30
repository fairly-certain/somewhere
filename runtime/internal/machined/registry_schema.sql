CREATE TABLE inventories (
 id TEXT PRIMARY KEY,
 captured_at TEXT NOT NULL,
 registered_at TEXT NOT NULL,
 actor_uid INTEGER NOT NULL,
 payload BLOB NOT NULL
);
CREATE TABLE migrations (
 id TEXT PRIMARY KEY,
 source_host TEXT NOT NULL,
 project TEXT NOT NULL,
 source_uuid TEXT NOT NULL,
 stage TEXT NOT NULL,
 inventory_id TEXT NOT NULL REFERENCES inventories(id),
 first_seen TEXT NOT NULL,
 last_seen TEXT NOT NULL,
 source BLOB NOT NULL,
 UNIQUE(source_host, project, source_uuid)
);
CREATE TABLE migration_events (
 sequence INTEGER PRIMARY KEY,
 migration_id TEXT NOT NULL REFERENCES migrations(id),
 occurred_at TEXT NOT NULL,
 stage TEXT NOT NULL,
 inventory_id TEXT NOT NULL REFERENCES inventories(id),
 actor_uid INTEGER NOT NULL,
 UNIQUE(migration_id, inventory_id)
);
CREATE TABLE artifacts (
 kind TEXT NOT NULL,
 digest TEXT NOT NULL,
 description BLOB NOT NULL,
 imported_at TEXT NOT NULL,
 actor_uid INTEGER NOT NULL,
 PRIMARY KEY(kind,digest)
);
CREATE TABLE artifact_imports (
 id TEXT PRIMARY KEY,
 kind TEXT NOT NULL,
 digest TEXT NOT NULL,
 description BLOB NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('receiving','verified','complete','failed')),
 actor_uid INTEGER NOT NULL,
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 error_code TEXT NOT NULL DEFAULT ''
);
CREATE TABLE machine_identity_allocator (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 next_vsock_cid INTEGER NOT NULL CHECK(next_vsock_cid BETWEEN 3 AND 4294967295)
);
CREATE TABLE storage_pool (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 store_id TEXT NOT NULL UNIQUE,
 record BLOB NOT NULL CHECK(json_valid(record))
);
CREATE TABLE image_templates (
 id TEXT PRIMARY KEY,
 pool_id TEXT NOT NULL REFERENCES storage_pool(store_id),
 image_kind TEXT NOT NULL DEFAULT 'image' CHECK(image_kind='image'),
 image_digest TEXT NOT NULL,
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(pool_id,image_digest),
 FOREIGN KEY(image_kind,image_digest) REFERENCES artifacts(kind,digest)
);
CREATE TABLE root_disks (
 id TEXT PRIMARY KEY,
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 template_id TEXT NOT NULL REFERENCES image_templates(id),
 record BLOB NOT NULL CHECK(json_valid(record))
, generation_id TEXT REFERENCES base_generations(id));
CREATE TABLE network_topology (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 network_id TEXT NOT NULL UNIQUE,
 next_slot INTEGER NOT NULL CHECK(next_slot BETWEEN 2 AND 255),
 record BLOB NOT NULL CHECK(json_valid(record))
);
CREATE TABLE network_services (
 network_id TEXT PRIMARY KEY REFERENCES network_topology(network_id),
 record BLOB NOT NULL CHECK(json_valid(record))
);
CREATE TABLE network_firewall_generations (
 network_id TEXT NOT NULL REFERENCES network_topology(network_id),
 sha256 TEXT NOT NULL,
 plan BLOB NOT NULL CHECK(json_valid(plan)),
 PRIMARY KEY(network_id,sha256)
);
CREATE TABLE network_firewall (
 network_id TEXT PRIMARY KEY REFERENCES network_topology(network_id),
 desired_sha256 TEXT NOT NULL,
 record BLOB NOT NULL CHECK(json_valid(record)),
 FOREIGN KEY(network_id,desired_sha256) REFERENCES network_firewall_generations(network_id,sha256)
);
CREATE TABLE network_resolver(network_id TEXT PRIMARY KEY REFERENCES network_topology(network_id),record BLOB NOT NULL CHECK(json_valid(record)));
CREATE TABLE "launch_attempts" (
 id TEXT PRIMARY KEY,
 machine_id TEXT NOT NULL REFERENCES machines(id),
 root_id TEXT REFERENCES root_disks(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 stage TEXT NOT NULL,
 record BLOB NOT NULL CHECK(json_valid(record)),
 network_lease_id TEXT REFERENCES network_leases(id), storage_layout_id TEXT REFERENCES storage_layouts(id), storage_layout_sha256 TEXT,
 CHECK(root_id IS NOT NULL OR stage IN ('preparing','stopped','exited','failed')),
 UNIQUE(actor_uid,request_id)
);
CREATE UNIQUE INDEX one_active_launch ON launch_attempts(machine_id) WHERE stage NOT IN ('stopped','exited','failed');
CREATE TABLE root_checkpoints (
 id TEXT PRIMARY KEY,
 machine_id TEXT NOT NULL REFERENCES machines(id),
 root_id TEXT NOT NULL REFERENCES root_disks(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('planned','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(actor_uid,request_id)
);
CREATE UNIQUE INDEX one_pending_root_checkpoint ON root_checkpoints(machine_id) WHERE stage='planned';
CREATE TABLE builder_seal_reservations (
 id TEXT PRIMARY KEY,
 machine_id TEXT NOT NULL REFERENCES machines(id),
 root_id TEXT NOT NULL REFERENCES root_disks(id),
 attempt_id TEXT NOT NULL REFERENCES launch_attempts(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('held','abandoned')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(actor_uid,request_id)
);
CREATE UNIQUE INDEX one_held_builder_seal ON builder_seal_reservations(machine_id) WHERE stage='held';
CREATE TABLE builder_seal_preparations (
 reservation_id TEXT PRIMARY KEY REFERENCES builder_seal_reservations(id),
 stage TEXT NOT NULL CHECK(stage IN ('planned','prepared')),
 record BLOB NOT NULL CHECK(json_valid(record))
);
CREATE TABLE guest_identity_boots (
 attempt_id TEXT PRIMARY KEY REFERENCES launch_attempts(id),
 machine_id TEXT NOT NULL REFERENCES machines(id),
 root_id TEXT NOT NULL REFERENCES root_disks(id),
 stage TEXT NOT NULL CHECK(stage IN ('planned','ready')),
 identity_machine_id TEXT REFERENCES guest_instance_identities(machine_id),
 record BLOB NOT NULL CHECK(json_valid(record))
);
CREATE TABLE guest_instance_identities (
 machine_id TEXT PRIMARY KEY REFERENCES machines(id),
 root_id TEXT NOT NULL UNIQUE REFERENCES root_disks(id),
 guest_machine_id TEXT NOT NULL UNIQUE,
 ed25519_digest TEXT NOT NULL UNIQUE,
 record BLOB NOT NULL CHECK(json_valid(record))
);
CREATE TABLE root_restores (
 id TEXT PRIMARY KEY,
 machine_id TEXT NOT NULL REFERENCES machines(id),
 root_id TEXT NOT NULL REFERENCES root_disks(id),
 source_checkpoint_id TEXT NOT NULL REFERENCES root_checkpoints(id),
 preservation_checkpoint_id TEXT NOT NULL UNIQUE REFERENCES root_checkpoints(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('preserving','preparing','copying','cleanup','ready','abandoned')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(actor_uid,request_id)
);
CREATE UNIQUE INDEX one_pending_root_restore ON root_restores(machine_id) WHERE stage NOT IN ('ready','abandoned');
CREATE TABLE base_verification_boots (
  id TEXT PRIMARY KEY, plan_id TEXT NOT NULL REFERENCES base_verifications(id),
  machine_id TEXT NOT NULL REFERENCES machines(id), root_id TEXT NOT NULL REFERENCES root_disks(id),
  attempt_id TEXT NOT NULL REFERENCES launch_attempts(id), actor_uid INTEGER NOT NULL,
  request_id TEXT NOT NULL, stage TEXT NOT NULL CHECK(stage IN('held','abandoned','released')),
  release_id TEXT, record BLOB NOT NULL CHECK(json_valid(record)), storage_sha256 TEXT, UNIQUE(actor_uid,request_id),
  CHECK((stage='released' AND release_id IS NOT NULL) OR (stage<>'released' AND release_id IS NULL)),
  FOREIGN KEY(id,release_id) REFERENCES base_verification_releases(boot_id,id) DEFERRABLE INITIALLY DEFERRED
 );
CREATE UNIQUE INDEX one_held_base_verification ON base_verification_boots(machine_id) WHERE stage='held';
CREATE TABLE base_inspections (
  id TEXT PRIMARY KEY, boot_id TEXT NOT NULL UNIQUE REFERENCES base_verification_boots(id),
  actor_uid INTEGER NOT NULL, stage TEXT NOT NULL CHECK(stage IN('planned','checked')),
  record BLOB NOT NULL CHECK(json_valid(record))
 );
CREATE TABLE base_probe_challenges (
  plan_id TEXT PRIMARY KEY REFERENCES base_verifications(id), actor_uid INTEGER NOT NULL,
  record BLOB NOT NULL CHECK(json_valid(record))
 );
CREATE TABLE base_probes (
  id TEXT PRIMARY KEY, boot_id TEXT NOT NULL UNIQUE REFERENCES base_verification_boots(id),
  plan_id TEXT NOT NULL REFERENCES base_probe_challenges(plan_id), machine_id TEXT NOT NULL REFERENCES machines(id),
  inspection_id TEXT REFERENCES base_inspections(id), predecessor_id TEXT REFERENCES base_probes(id),
  actor_uid INTEGER NOT NULL, phase TEXT NOT NULL CHECK(phase IN('write','persist')),
  stage TEXT NOT NULL CHECK(stage IN('planned','checked')), record BLOB NOT NULL CHECK(json_valid(record)),
  UNIQUE(plan_id,machine_id,phase), UNIQUE(id,boot_id),
  CHECK((phase='write' AND inspection_id IS NOT NULL AND predecessor_id IS NULL) OR
        (phase='persist' AND inspection_id IS NULL AND predecessor_id IS NOT NULL))
 );
CREATE TABLE base_verification_releases (
  id TEXT PRIMARY KEY, boot_id TEXT NOT NULL UNIQUE REFERENCES base_verification_boots(id),
  probe_id TEXT NOT NULL UNIQUE, actor_uid INTEGER NOT NULL,
  record BLOB NOT NULL CHECK(json_valid(record)), UNIQUE(boot_id,id),
  FOREIGN KEY(probe_id,boot_id) REFERENCES base_probes(id,boot_id)
 );
CREATE TABLE portable_export_artifacts(
 export_id TEXT NOT NULL REFERENCES portable_exports(id),kind TEXT NOT NULL CHECK(kind IN('image','kernel','vmm')),
 digest TEXT NOT NULL,PRIMARY KEY(export_id,kind),FOREIGN KEY(kind,digest) REFERENCES artifacts(kind,digest));
CREATE TABLE portable_imports(
 id TEXT PRIMARY KEY,actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN('receiving','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id));
CREATE TABLE "machines" (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL, spec BLOB NOT NULL, record BLOB NOT NULL,
 vsock_cid INTEGER NOT NULL UNIQUE CHECK(vsock_cid BETWEEN 3 AND 4294967294),
 mac TEXT NOT NULL UNIQUE,
 image_kind TEXT NOT NULL DEFAULT 'image' CHECK(image_kind='image'), image_digest TEXT NOT NULL,
 kernel_kind TEXT NOT NULL DEFAULT 'kernel' CHECK(kernel_kind='kernel'), kernel_digest TEXT NOT NULL,
 vmm_kind TEXT NOT NULL DEFAULT 'vmm' CHECK(vmm_kind='vmm'), vmm_digest TEXT NOT NULL,
 generation_id TEXT REFERENCES base_generations(id), UNIQUE(owner_uid,request_id),
 FOREIGN KEY(image_kind,image_digest) REFERENCES artifacts(kind,digest),
 FOREIGN KEY(kernel_kind,kernel_digest) REFERENCES artifacts(kind,digest),
 FOREIGN KEY(vmm_kind,vmm_digest) REFERENCES artifacts(kind,digest)
);
CREATE TABLE machine_names (
 name TEXT PRIMARY KEY,
 machine_id TEXT UNIQUE REFERENCES machines(id),
 restore_id TEXT UNIQUE REFERENCES portable_restores(id),
 CHECK(machine_id IS NOT NULL OR restore_id IS NOT NULL)
);
CREATE TABLE machine_destruction_reservations (
 id TEXT PRIMARY KEY,
 machine_id TEXT NOT NULL REFERENCES machines(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('held','abandoned')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(actor_uid,request_id)
);
CREATE UNIQUE INDEX one_held_machine_destruction ON machine_destruction_reservations(machine_id) WHERE stage='held';
CREATE TABLE machine_process_retirements (
 id TEXT PRIMARY KEY,
 reservation_id TEXT NOT NULL UNIQUE REFERENCES machine_destruction_reservations(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('stopping','inactive')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(actor_uid,request_id)
);
CREATE TABLE machine_file_cleanups (
 id TEXT PRIMARY KEY,
 retirement_id TEXT NOT NULL UNIQUE REFERENCES machine_process_retirements(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('reviewing','removing','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(actor_uid,request_id)
);
CREATE TABLE "network_leases" (
 id TEXT PRIMARY KEY, machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 network_id TEXT NOT NULL REFERENCES network_topology(network_id),
 identity_id TEXT NOT NULL UNIQUE REFERENCES host_identities(machine_id),
 address TEXT NOT NULL, mac TEXT NOT NULL UNIQUE, tap TEXT NOT NULL UNIQUE,
 record BLOB NOT NULL CHECK(json_valid(record)), CHECK(machine_id=identity_id)
);
CREATE TABLE network_lease_allocations (
 lease_id TEXT PRIMARY KEY REFERENCES network_leases(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 address TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('active','retiring','released'))
);
CREATE UNIQUE INDEX allocated_network_address ON network_lease_allocations(address) WHERE state<>'released';
CREATE TABLE machine_network_cleanups (
 id TEXT PRIMARY KEY,
 file_cleanup_id TEXT NOT NULL UNIQUE REFERENCES machine_file_cleanups(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 actor_uid INTEGER NOT NULL, request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('removing','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)), UNIQUE(actor_uid,request_id)
);
CREATE TABLE machine_storage_cleanups (
 id TEXT PRIMARY KEY,
 network_cleanup_id TEXT NOT NULL UNIQUE REFERENCES machine_network_cleanups(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 actor_uid INTEGER NOT NULL, request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('reviewing','removing','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)), UNIQUE(actor_uid,request_id)
);
CREATE TABLE "host_identities" (
 machine_id TEXT PRIMARY KEY REFERENCES machines(id),
 account_name TEXT NOT NULL UNIQUE,
 uid INTEGER, gid INTEGER,
 record BLOB NOT NULL CHECK(json_valid(record)),
 CHECK((uid IS NULL AND gid IS NULL) OR
       (uid IS NOT NULL AND gid IS NOT NULL AND
        uid BETWEEN 1 AND 4294967294 AND gid BETWEEN 1 AND 4294967294))
);
CREATE TABLE host_identity_allocations (
 machine_id TEXT PRIMARY KEY REFERENCES host_identities(machine_id),
 uid INTEGER NOT NULL CHECK(uid BETWEEN 1 AND 4294967294),
 gid INTEGER NOT NULL CHECK(gid BETWEEN 1 AND 4294967294),
 state TEXT NOT NULL CHECK(state IN ('held','released'))
);
CREATE UNIQUE INDEX held_identity_uid ON host_identity_allocations(uid) WHERE state='held';
CREATE UNIQUE INDEX held_identity_gid ON host_identity_allocations(gid) WHERE state='held';
CREATE TABLE machine_account_cleanups (
 id TEXT PRIMARY KEY,
 storage_cleanup_id TEXT NOT NULL UNIQUE REFERENCES machine_storage_cleanups(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 actor_uid INTEGER NOT NULL, request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('reviewing','removing','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id)
);
CREATE TABLE machine_retirements (
 id TEXT PRIMARY KEY,
 account_cleanup_id TEXT NOT NULL UNIQUE REFERENCES machine_account_cleanups(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 actor_uid INTEGER NOT NULL, request_id TEXT NOT NULL,
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id)
);
CREATE TABLE machine_suspensions (
 id TEXT PRIMARY KEY,machine_id TEXT NOT NULL REFERENCES machines(id),
 actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('capturing','captured','checkpointing','ready','abandoning','abandoned')),
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id));
CREATE TABLE machine_suspension_allocations (
 machine_id TEXT PRIMARY KEY REFERENCES machines(id),
 suspension_id TEXT NOT NULL UNIQUE REFERENCES machine_suspensions(id),
 state TEXT NOT NULL CHECK(state IN ('held','released')));
CREATE TABLE memory_captures (
 id TEXT PRIMARY KEY,suspension_id TEXT NOT NULL REFERENCES machine_suspensions(id),
 machine_id TEXT NOT NULL REFERENCES machines(id),
 stage TEXT NOT NULL CHECK(stage IN ('planned','incomplete','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)));
CREATE TABLE machine_resumes (
 id TEXT PRIMARY KEY,machine_id TEXT NOT NULL REFERENCES machines(id),
 generation_id TEXT NOT NULL UNIQUE REFERENCES saved_generations(id),
 attempt_id TEXT NOT NULL UNIQUE REFERENCES launch_attempts(id),
 actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('planned','prepared','activating','loading','loaded','executing','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)), clock_required INTEGER NOT NULL DEFAULT 0 CHECK(clock_required IN (0,1) AND (clock_required=0 OR stage<>'ready' OR COALESCE(json_type(record,'$.clock')='object',0))),UNIQUE(actor_uid,request_id));
CREATE TABLE machine_resume_authorities (
 generation_id TEXT PRIMARY KEY REFERENCES saved_generations(id),
 resume_id TEXT NOT NULL UNIQUE REFERENCES machine_resumes(id),
 attempt_id TEXT NOT NULL UNIQUE REFERENCES launch_attempts(id),
 process BLOB NOT NULL CHECK(json_valid(process)));
CREATE TABLE machine_memory_cleanups (
 id TEXT PRIMARY KEY,retirement_id TEXT NOT NULL UNIQUE REFERENCES machine_process_retirements(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('reviewing','removing','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id));
CREATE TABLE machine_state_retirements (
 reservation_id TEXT PRIMARY KEY REFERENCES machine_destruction_reservations(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 suspension_id TEXT NOT NULL UNIQUE REFERENCES machine_suspensions(id),
 stage TEXT NOT NULL CHECK(stage IN ('held','inactive')),
 record BLOB NOT NULL CHECK(json_valid(record)));
CREATE TABLE data_volumes (
 id TEXT PRIMARY KEY, machine_id TEXT NOT NULL REFERENCES machines(id),
 store_id TEXT NOT NULL, volume_key TEXT NOT NULL,
 capacity_bytes INTEGER NOT NULL CHECK(capacity_bytes>=16384 AND capacity_bytes%16384=0 AND capacity_bytes<=70368744177664),
 actor_uid INTEGER NOT NULL, request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('planned','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(machine_id,volume_key), UNIQUE(actor_uid,request_id));
CREATE UNIQUE INDEX root_disk_machine_binding ON root_disks(id,machine_id);
CREATE UNIQUE INDEX data_volume_machine_binding ON data_volumes(id,machine_id);
CREATE TABLE storage_layouts (
 id TEXT PRIMARY KEY,machine_id TEXT NOT NULL REFERENCES machines(id),
 previous_layout_id TEXT,actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(id,machine_id),UNIQUE(actor_uid,request_id),
 FOREIGN KEY(previous_layout_id,machine_id) REFERENCES storage_layouts(id,machine_id));
CREATE TABLE storage_layout_members (
 layout_id TEXT NOT NULL,machine_id TEXT NOT NULL,position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 15),
 root_id TEXT,data_id TEXT,store_id TEXT NOT NULL,guid TEXT NOT NULL,
 capacity_bytes INTEGER NOT NULL CHECK(capacity_bytes>=512 AND capacity_bytes%512=0 AND capacity_bytes<=70368744177664),
 volume_key TEXT NOT NULL,
 CHECK((position=0 AND root_id IS NOT NULL AND data_id IS NULL AND volume_key='') OR
       (position>0 AND root_id IS NULL AND data_id IS NOT NULL AND volume_key<>'')),
 PRIMARY KEY(layout_id,position),UNIQUE(layout_id,data_id),
 FOREIGN KEY(layout_id,machine_id) REFERENCES storage_layouts(id,machine_id),
 FOREIGN KEY(root_id,machine_id) REFERENCES root_disks(id,machine_id),
 FOREIGN KEY(data_id,machine_id) REFERENCES data_volumes(id,machine_id));
CREATE TABLE machine_storage_heads (
 machine_id TEXT PRIMARY KEY REFERENCES machines(id),layout_id TEXT NOT NULL,
 FOREIGN KEY(layout_id,machine_id) REFERENCES storage_layouts(id,machine_id));
CREATE TABLE disk_generations (
 id TEXT PRIMARY KEY,machine_id TEXT NOT NULL REFERENCES machines(id),layout_id TEXT NOT NULL,
 actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,stage TEXT NOT NULL CHECK(stage IN ('planned','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)), owner_suspension_id TEXT REFERENCES machine_suspensions(id), owner_seal_id TEXT REFERENCES builder_seal_reservations(id),UNIQUE(actor_uid,request_id),UNIQUE(id,machine_id,layout_id),
 FOREIGN KEY(layout_id,machine_id) REFERENCES storage_layouts(id,machine_id));
CREATE UNIQUE INDEX one_pending_disk_generation ON disk_generations(machine_id) WHERE stage='planned';
CREATE TABLE disk_generation_members (
 id TEXT PRIMARY KEY,generation_id TEXT NOT NULL,machine_id TEXT NOT NULL,layout_id TEXT NOT NULL,
 position INTEGER NOT NULL,snapshot_guid TEXT,UNIQUE(generation_id,position),
 FOREIGN KEY(generation_id,machine_id,layout_id) REFERENCES disk_generations(id,machine_id,layout_id),
 FOREIGN KEY(layout_id,position) REFERENCES storage_layout_members(layout_id,position));
CREATE TRIGGER launch_storage_insert BEFORE INSERT ON launch_attempts WHEN NOT (
 (NEW.storage_layout_id IS NULL AND NEW.storage_layout_sha256 IS NULL) OR
 (NEW.storage_layout_id IS NOT NULL AND NEW.storage_layout_sha256 IS NOT NULL AND length(NEW.storage_layout_sha256)=64 AND NEW.storage_layout_sha256 NOT GLOB '*[^0123456789abcdef]*' AND EXISTS(
 SELECT 1 FROM storage_layout_members l WHERE l.layout_id=NEW.storage_layout_id AND l.machine_id=NEW.machine_id AND l.position=0 AND l.root_id=NEW.root_id)))
BEGIN SELECT RAISE(ABORT,'invalid launch storage binding'); END;
CREATE TRIGGER launch_storage_update BEFORE UPDATE OF storage_layout_id,storage_layout_sha256,machine_id,root_id ON launch_attempts WHEN NOT (
 (NEW.storage_layout_id IS NULL AND NEW.storage_layout_sha256 IS NULL) OR
 (NEW.storage_layout_id IS NOT NULL AND NEW.storage_layout_sha256 IS NOT NULL AND length(NEW.storage_layout_sha256)=64 AND NEW.storage_layout_sha256 NOT GLOB '*[^0123456789abcdef]*' AND EXISTS(
 SELECT 1 FROM storage_layout_members l WHERE l.layout_id=NEW.storage_layout_id AND l.machine_id=NEW.machine_id AND l.position=0 AND l.root_id=NEW.root_id)))
BEGIN SELECT RAISE(ABORT,'invalid launch storage binding'); END;
CREATE TRIGGER launch_storage_immutable BEFORE UPDATE OF storage_layout_id,storage_layout_sha256 ON launch_attempts
WHEN (OLD.storage_layout_id IS NOT NEW.storage_layout_id OR OLD.storage_layout_sha256 IS NOT NEW.storage_layout_sha256)
AND NOT (OLD.stage='preparing' AND OLD.root_id IS NULL AND OLD.storage_layout_id IS NULL AND NEW.stage='planned')
BEGIN SELECT RAISE(ABORT,'launch storage selection is immutable'); END;
CREATE UNIQUE INDEX disk_generation_suspension_owner ON disk_generations(owner_suspension_id) WHERE owner_suspension_id IS NOT NULL;
CREATE TRIGGER disk_generation_owner_insert BEFORE INSERT ON disk_generations WHEN NEW.owner_suspension_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM machine_suspensions s WHERE s.id=NEW.owner_suspension_id AND s.machine_id=NEW.machine_id)
BEGIN SELECT RAISE(ABORT,'invalid disk generation owner'); END;
CREATE TRIGGER disk_generation_owner_immutable BEFORE UPDATE OF owner_suspension_id ON disk_generations WHEN OLD.owner_suspension_id IS NOT NEW.owner_suspension_id
BEGIN SELECT RAISE(ABORT,'disk generation owner is immutable'); END;
CREATE TABLE "saved_generations" (
 id TEXT PRIMARY KEY REFERENCES machine_suspensions(id),machine_id TEXT NOT NULL REFERENCES machines(id),
 checkpoint_id TEXT UNIQUE REFERENCES root_checkpoints(id),disk_generation_id TEXT UNIQUE REFERENCES disk_generations(id),
 capture_id TEXT NOT NULL UNIQUE REFERENCES memory_captures(id),record BLOB NOT NULL CHECK(json_valid(record)),
 CHECK((checkpoint_id IS NOT NULL AND disk_generation_id IS NULL) OR (checkpoint_id IS NULL AND disk_generation_id IS NOT NULL)));
CREATE TRIGGER saved_complete_disks BEFORE INSERT ON saved_generations WHEN NEW.disk_generation_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM disk_generations d JOIN machine_suspensions s ON s.id=NEW.id
 JOIN launch_attempts a ON a.id=json_extract(s.record,'$.source.id')
 WHERE d.id=NEW.disk_generation_id AND d.owner_suspension_id=NEW.id AND d.stage='ready'
 AND d.machine_id=NEW.machine_id AND s.machine_id=NEW.machine_id AND a.machine_id=NEW.machine_id AND a.storage_layout_id=d.layout_id)
BEGIN SELECT RAISE(ABORT,'incomplete disk and RAM pair'); END;
CREATE TABLE "portable_exports" (
 id TEXT PRIMARY KEY,checkpoint_id TEXT REFERENCES root_checkpoints(id),disk_generation_id TEXT REFERENCES disk_generations(id),
 machine_id TEXT NOT NULL REFERENCES machines(id),root_id TEXT NOT NULL REFERENCES root_disks(id),actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN('preparing','copying','packing','cleanup','ready')),record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(actor_uid,request_id),UNIQUE(id,disk_generation_id),
 CHECK((checkpoint_id IS NOT NULL AND disk_generation_id IS NULL) OR (checkpoint_id IS NULL AND disk_generation_id IS NOT NULL)));
CREATE UNIQUE INDEX disk_generation_export_member ON disk_generation_members(id,generation_id,position);
CREATE TABLE portable_export_volumes (
 export_id TEXT NOT NULL,generation_id TEXT NOT NULL,position INTEGER NOT NULL,reader_id TEXT NOT NULL UNIQUE,
 checkpoint_id TEXT NOT NULL,reader_guid TEXT,copy_sha256 TEXT,cleaned INTEGER NOT NULL DEFAULT 0 CHECK(cleaned IN(0,1)),
 PRIMARY KEY(export_id,position),FOREIGN KEY(export_id,generation_id) REFERENCES portable_exports(id,disk_generation_id),
 FOREIGN KEY(checkpoint_id,generation_id,position) REFERENCES disk_generation_members(id,generation_id,position));
CREATE TRIGGER portable_generation_source BEFORE INSERT ON portable_exports WHEN NEW.disk_generation_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM disk_generations d JOIN storage_layout_members v ON v.layout_id=d.layout_id AND v.position=0
 WHERE d.id=NEW.disk_generation_id AND d.machine_id=NEW.machine_id AND d.stage='ready' AND d.owner_suspension_id IS NULL AND v.root_id=NEW.root_id)
BEGIN SELECT RAISE(ABORT,'invalid complete portable source'); END;
CREATE TRIGGER portable_source_immutable BEFORE UPDATE OF checkpoint_id,disk_generation_id,machine_id,root_id ON portable_exports
WHEN OLD.checkpoint_id IS NOT NEW.checkpoint_id OR OLD.disk_generation_id IS NOT NEW.disk_generation_id OR OLD.machine_id IS NOT NEW.machine_id OR OLD.root_id IS NOT NEW.root_id
BEGIN SELECT RAISE(ABORT,'portable source is immutable'); END;
CREATE TABLE portable_restore_volumes(
 restore_id TEXT NOT NULL,machine_id TEXT NOT NULL,position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 15),
 source_id TEXT NOT NULL,destination_id TEXT NOT NULL UNIQUE,capacity_bytes INTEGER NOT NULL,volume_key TEXT NOT NULL,
 root_id TEXT REFERENCES root_disks(id),data_id TEXT REFERENCES data_volumes(id),destination_guid TEXT,copy_sha256 TEXT,
 PRIMARY KEY(restore_id,position),UNIQUE(restore_id,source_id),
 FOREIGN KEY(restore_id,machine_id) REFERENCES portable_restores(id,machine_id),
 CHECK((position=0 AND data_id IS NULL AND volume_key='') OR (position>0 AND root_id IS NULL AND volume_key<>'')),
 CHECK(root_id IS NULL OR root_id=destination_id),CHECK(data_id IS NULL OR data_id=destination_id),
 CHECK((destination_guid IS NULL AND root_id IS NULL AND data_id IS NULL AND copy_sha256 IS NULL) OR
       (destination_guid IS NOT NULL AND (root_id IS NOT NULL OR data_id IS NOT NULL))));
CREATE TRIGGER portable_restore_volume_immutable BEFORE UPDATE ON portable_restore_volumes
WHEN NEW.restore_id<>OLD.restore_id OR NEW.machine_id<>OLD.machine_id OR NEW.position<>OLD.position OR NEW.source_id<>OLD.source_id OR NEW.destination_id<>OLD.destination_id OR NEW.capacity_bytes<>OLD.capacity_bytes OR NEW.volume_key<>OLD.volume_key
BEGIN SELECT RAISE(ABORT,'portable restore destination mapping is immutable'); END;
CREATE TABLE "portable_restores"(
 id TEXT PRIMARY KEY,import_id TEXT NOT NULL REFERENCES portable_imports(id),actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,name TEXT NOT NULL,
 machine_id TEXT UNIQUE REFERENCES machines(id),stage TEXT NOT NULL CHECK(stage IN('extracting','artifacts','defining','preparing','copying','identity-preparing','identity-reboot','activating','stopping','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),storage_layout_id TEXT,UNIQUE(actor_uid,request_id));
CREATE UNIQUE INDEX portable_restore_machine_binding ON portable_restores(id,machine_id);
CREATE TRIGGER portable_restore_layout_immutable BEFORE UPDATE OF storage_layout_id ON portable_restores WHEN OLD.storage_layout_id IS NOT NULL AND NEW.storage_layout_id IS NOT OLD.storage_layout_id BEGIN SELECT RAISE(ABORT,'portable restore layout plan is immutable'); END;
CREATE TABLE portable_restore_cancellations(
 id TEXT PRIMARY KEY,restore_id TEXT NOT NULL UNIQUE REFERENCES portable_restores(id),actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 machine_id TEXT UNIQUE REFERENCES machines(id),reservation_id TEXT UNIQUE REFERENCES machine_destruction_reservations(id),retirement_id TEXT UNIQUE REFERENCES machine_retirements(id),
 stage TEXT NOT NULL CHECK(stage IN('verifying','destroying','reviewing','removing','ready')),restore_sha256 TEXT NOT NULL,archive_sha256 TEXT,record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id),
 FOREIGN KEY(restore_id,machine_id) REFERENCES portable_restores(id,machine_id));
CREATE TRIGGER cancelled_restore_frozen BEFORE UPDATE ON portable_restores WHEN EXISTS(SELECT 1 FROM portable_restore_cancellations c WHERE c.restore_id=OLD.id) BEGIN SELECT RAISE(ABORT,'cancelled restore is frozen'); END;
CREATE TRIGGER restore_cancellation_source_immutable BEFORE UPDATE OF restore_id,actor_uid,request_id,machine_id,restore_sha256 ON portable_restore_cancellations
WHEN NEW.restore_id IS NOT OLD.restore_id OR NEW.actor_uid IS NOT OLD.actor_uid OR NEW.request_id IS NOT OLD.request_id OR NEW.machine_id IS NOT OLD.machine_id OR NEW.restore_sha256 IS NOT OLD.restore_sha256
BEGIN SELECT RAISE(ABORT,'restore cancellation source is immutable'); END;
CREATE TRIGGER restore_cancellation_reservation_held BEFORE UPDATE OF stage ON machine_destruction_reservations WHEN NEW.stage='abandoned' AND EXISTS(SELECT 1 FROM portable_restore_cancellations c WHERE c.reservation_id=OLD.id) BEGIN SELECT RAISE(ABORT,'restore cancellation owns destruction'); END;
CREATE TABLE generation_clones (
 id TEXT PRIMARY KEY,generation_id TEXT NOT NULL REFERENCES disk_generations(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('preparing','identity-preparing','identity-reboot','activating','stopping','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)), candidate_id TEXT REFERENCES base_generations(id), publication_id TEXT REFERENCES application_base_publications(id),UNIQUE(actor_uid,request_id));
CREATE TABLE generation_clone_members (
 clone_id TEXT NOT NULL REFERENCES generation_clones(id),position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 15),
 destination_id TEXT NOT NULL UNIQUE,source_snapshot_id TEXT NOT NULL REFERENCES disk_generation_members(id),
 origin BLOB NOT NULL CHECK(json_valid(origin)),PRIMARY KEY(clone_id,position));
CREATE TRIGGER immutable_generation_clone_members BEFORE UPDATE ON generation_clone_members BEGIN SELECT RAISE(ABORT,'immutable clone source');END;
CREATE TRIGGER immutable_generation_clone_member_delete BEFORE DELETE ON generation_clone_members BEGIN SELECT RAISE(ABORT,'retained clone source');END;
CREATE TRIGGER immutable_generation_clone_binding BEFORE UPDATE ON generation_clones
 WHEN NEW.id<>OLD.id OR NEW.generation_id<>OLD.generation_id OR NEW.machine_id<>OLD.machine_id OR NEW.actor_uid<>OLD.actor_uid OR NEW.request_id<>OLD.request_id
 BEGIN SELECT RAISE(ABORT,'immutable clone binding');END;
CREATE TABLE builder_storage (
 id TEXT PRIMARY KEY,machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),store_id TEXT NOT NULL,layout_id TEXT NOT NULL UNIQUE,
 actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,request_sha TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN('preparing','initializing','rebooting','verifying','stopping','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id));
CREATE TABLE builder_storage_members (
 builder_id TEXT NOT NULL REFERENCES builder_storage(id),position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 2),
 volume_id TEXT NOT NULL UNIQUE,volume_key TEXT NOT NULL,capacity_bytes INTEGER NOT NULL,filesystem_uuid TEXT NOT NULL,
 PRIMARY KEY(builder_id,position),UNIQUE(builder_id,volume_key),
 CHECK((position=0 AND volume_key='' AND filesystem_uuid='') OR (position>0 AND volume_key<>'' AND filesystem_uuid<>'')));
CREATE TRIGGER immutable_builder_storage_binding BEFORE UPDATE OF id,machine_id,store_id,layout_id,actor_uid,request_id,request_sha ON builder_storage
 BEGIN SELECT RAISE(ABORT,'builder storage binding is immutable');END;
CREATE TRIGGER immutable_builder_storage_member_update BEFORE UPDATE ON builder_storage_members BEGIN SELECT RAISE(ABORT,'builder disk plan is immutable');END;
CREATE TRIGGER immutable_builder_storage_member_delete BEFORE DELETE ON builder_storage_members BEGIN SELECT RAISE(ABORT,'builder disk plan is retained');END;
CREATE TABLE builder_seal_storage (
 reservation_id TEXT PRIMARY KEY REFERENCES builder_seal_reservations(id),
 builder_id TEXT NOT NULL REFERENCES builder_storage(id),
 layout_id TEXT NOT NULL REFERENCES storage_layouts(id),
 record BLOB NOT NULL CHECK(json_valid(record)),
 CHECK(json_extract(record,'$.builder_id')=builder_id AND json_extract(record,'$.layout_id')=layout_id));
CREATE TRIGGER immutable_builder_seal_storage_update BEFORE UPDATE ON builder_seal_storage BEGIN SELECT RAISE(ABORT,'sealing storage is immutable');END;
CREATE TRIGGER immutable_builder_seal_storage_delete BEFORE DELETE ON builder_seal_storage BEGIN SELECT RAISE(ABORT,'sealing storage is retained');END;
CREATE UNIQUE INDEX disk_generation_seal_owner ON disk_generations(owner_seal_id) WHERE owner_seal_id IS NOT NULL;
CREATE TRIGGER disk_generation_seal_insert BEFORE INSERT ON disk_generations WHEN NEW.owner_seal_id IS NOT NULL AND
 (NEW.owner_suspension_id IS NOT NULL OR NOT EXISTS(
 SELECT 1 FROM builder_seal_reservations s JOIN builder_seal_storage b ON b.reservation_id=s.id
 JOIN builder_seal_preparations p ON p.reservation_id=s.id
 WHERE s.id=NEW.owner_seal_id AND s.machine_id=NEW.machine_id AND s.stage='held' AND p.stage='prepared' AND b.layout_id=NEW.layout_id))
BEGIN SELECT RAISE(ABORT,'invalid sealed disk generation owner');END;
CREATE TRIGGER disk_generation_seal_immutable BEFORE UPDATE OF owner_seal_id,owner_suspension_id,machine_id,layout_id,actor_uid,request_id ON disk_generations WHEN
 OLD.owner_seal_id IS NOT NEW.owner_seal_id OR (OLD.owner_seal_id IS NOT NULL AND
 (OLD.owner_suspension_id IS NOT NEW.owner_suspension_id OR OLD.machine_id IS NOT NEW.machine_id OR OLD.layout_id IS NOT NEW.layout_id OR OLD.actor_uid IS NOT NEW.actor_uid OR OLD.request_id IS NOT NEW.request_id))
BEGIN SELECT RAISE(ABORT,'sealed generation binding is immutable');END;
CREATE TABLE "builder_seal_captures" (
 reservation_id TEXT PRIMARY KEY REFERENCES builder_seal_preparations(reservation_id),
 checkpoint_id TEXT UNIQUE REFERENCES root_checkpoints(id),
 disk_generation_id TEXT UNIQUE REFERENCES disk_generations(id),
 stage TEXT NOT NULL CHECK(stage IN ('planned','captured')),record BLOB NOT NULL CHECK(json_valid(record)),
 CHECK((checkpoint_id IS NOT NULL AND disk_generation_id IS NULL) OR (checkpoint_id IS NULL AND disk_generation_id IS NOT NULL)));
CREATE TRIGGER builder_capture_complete_insert BEFORE INSERT ON builder_seal_captures WHEN NEW.disk_generation_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM disk_generations d WHERE d.id=NEW.disk_generation_id AND d.owner_seal_id=NEW.reservation_id AND d.owner_suspension_id IS NULL AND d.stage='planned')
BEGIN SELECT RAISE(ABORT,'complete capture requires its sealed generation');END;
CREATE TRIGGER builder_capture_source_immutable BEFORE UPDATE OF reservation_id,checkpoint_id,disk_generation_id ON builder_seal_captures WHEN
 OLD.reservation_id IS NOT NEW.reservation_id OR OLD.checkpoint_id IS NOT NEW.checkpoint_id OR OLD.disk_generation_id IS NOT NEW.disk_generation_id
BEGIN SELECT RAISE(ABORT,'capture source is immutable');END;
CREATE TRIGGER builder_capture_complete_ready BEFORE UPDATE OF stage ON builder_seal_captures WHEN NEW.disk_generation_id IS NOT NULL AND NEW.stage='captured' AND NOT EXISTS(
 SELECT 1 FROM disk_generations d WHERE d.id=NEW.disk_generation_id AND d.owner_seal_id=NEW.reservation_id AND d.stage='ready')
BEGIN SELECT RAISE(ABORT,'complete generation is not ready');END;
CREATE TRIGGER portable_sealed_source BEFORE INSERT ON portable_exports WHEN NEW.disk_generation_id IS NOT NULL AND EXISTS(
 SELECT 1 FROM disk_generations d WHERE d.id=NEW.disk_generation_id AND d.owner_seal_id IS NOT NULL)
BEGIN SELECT RAISE(ABORT,'sealed generation requires candidate admission');END;
CREATE TABLE "base_generations" (
 id TEXT PRIMARY KEY,capture_id TEXT NOT NULL UNIQUE REFERENCES builder_seal_captures(reservation_id),
 checkpoint_id TEXT UNIQUE REFERENCES root_checkpoints(id),disk_generation_id TEXT UNIQUE REFERENCES disk_generations(id),
 actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id),
 CHECK((checkpoint_id IS NOT NULL AND disk_generation_id IS NULL) OR (checkpoint_id IS NULL AND disk_generation_id IS NOT NULL)));
CREATE TRIGGER complete_candidate_source BEFORE INSERT ON base_generations WHEN NEW.disk_generation_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM builder_seal_captures c JOIN disk_generations d ON d.id=c.disk_generation_id
 WHERE c.reservation_id=NEW.capture_id AND c.disk_generation_id=NEW.disk_generation_id AND c.stage='captured'
 AND d.owner_seal_id=c.reservation_id AND d.stage='ready')
BEGIN SELECT RAISE(ABORT,'candidate requires its captured complete generation');END;
CREATE TRIGGER immutable_base_candidate_source BEFORE UPDATE ON base_generations WHEN
 NEW.id IS NOT OLD.id OR NEW.capture_id IS NOT OLD.capture_id OR NEW.checkpoint_id IS NOT OLD.checkpoint_id OR NEW.disk_generation_id IS NOT OLD.disk_generation_id OR NEW.actor_uid IS NOT OLD.actor_uid OR NEW.request_id IS NOT OLD.request_id
BEGIN SELECT RAISE(ABORT,'candidate source is immutable');END;
CREATE TRIGGER immutable_clone_candidate BEFORE UPDATE OF candidate_id ON generation_clones WHEN OLD.candidate_id IS NOT NEW.candidate_id
BEGIN SELECT RAISE(ABORT,'clone candidate is immutable');END;
CREATE TRIGGER immutable_verification_boot_storage BEFORE UPDATE OF storage_sha256 ON base_verification_boots WHEN OLD.storage_sha256 IS NOT NEW.storage_sha256
BEGIN SELECT RAISE(ABORT,'verification boot storage is immutable');END;
CREATE TABLE base_campaigns (
 id TEXT PRIMARY KEY,plan_id TEXT NOT NULL UNIQUE REFERENCES base_verifications(id),
 candidate_id TEXT NOT NULL REFERENCES base_generations(id),storage_layout_id TEXT NOT NULL REFERENCES storage_layouts(id),
 actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id));
CREATE TABLE base_campaign_members (
 campaign_id TEXT NOT NULL REFERENCES base_campaigns(id),position INTEGER NOT NULL CHECK(position IN(0,1)),
 machine_id TEXT NOT NULL REFERENCES machines(id),layout_id TEXT NOT NULL,
 write_probe_id TEXT NOT NULL REFERENCES base_probes(id),persist_probe_id TEXT NOT NULL REFERENCES base_probes(id),
 write_release_id TEXT NOT NULL REFERENCES base_verification_releases(id),persist_release_id TEXT NOT NULL REFERENCES base_verification_releases(id),
 evidence_sha256 TEXT NOT NULL,PRIMARY KEY(campaign_id,position),UNIQUE(campaign_id,machine_id),
 FOREIGN KEY(layout_id,machine_id) REFERENCES storage_layouts(id,machine_id));
CREATE TRIGGER complete_campaign_source BEFORE INSERT ON base_campaigns WHEN NOT EXISTS(
 SELECT 1 FROM base_verifications p WHERE p.id=NEW.plan_id AND p.generation_id=NEW.candidate_id
 AND p.storage_layout_id=NEW.storage_layout_id AND p.actor_uid=NEW.actor_uid AND p.stage='planned')
BEGIN SELECT RAISE(ABORT,'campaign requires its complete verification source');END;
CREATE TRIGGER complete_campaign_member BEFORE INSERT ON base_campaign_members WHEN NOT EXISTS(
 SELECT 1 FROM base_campaigns c JOIN base_probes w ON w.id=NEW.write_probe_id
 JOIN base_probes p ON p.id=NEW.persist_probe_id
 JOIN base_verification_releases wr ON wr.id=NEW.write_release_id
 JOIN base_verification_releases pr ON pr.id=NEW.persist_release_id
 WHERE c.id=NEW.campaign_id AND w.plan_id=c.plan_id AND p.plan_id=c.plan_id
 AND w.machine_id=NEW.machine_id AND p.machine_id=NEW.machine_id AND w.actor_uid=c.actor_uid AND p.actor_uid=c.actor_uid
 AND w.phase='write' AND p.phase='persist' AND w.stage='checked' AND p.stage='checked' AND p.predecessor_id=w.id
 AND json_extract(w.record,'$.spec.volume_policy')='complete-volumes-v1' AND json_extract(p.record,'$.spec.volume_policy')='complete-volumes-v1'
 AND json_extract(w.record,'$.receipt.schema')=2 AND json_extract(p.record,'$.receipt.schema')=2
 AND wr.probe_id=w.id AND pr.probe_id=p.id AND wr.actor_uid=c.actor_uid AND pr.actor_uid=c.actor_uid)
BEGIN SELECT RAISE(ABORT,'campaign requires complete write and cold proofs');END;
CREATE TRIGGER immutable_base_campaign_update BEFORE UPDATE ON base_campaigns BEGIN SELECT RAISE(ABORT,'campaign evidence is immutable');END;
CREATE TRIGGER immutable_base_campaign_delete BEFORE DELETE ON base_campaigns BEGIN SELECT RAISE(ABORT,'campaign evidence is retained');END;
CREATE TRIGGER immutable_base_campaign_member_update BEFORE UPDATE ON base_campaign_members BEGIN SELECT RAISE(ABORT,'campaign member is immutable');END;
CREATE TRIGGER immutable_base_campaign_member_delete BEFORE DELETE ON base_campaign_members BEGIN SELECT RAISE(ABORT,'campaign member is retained');END;
CREATE TABLE public_base_builds (
 id TEXT PRIMARY KEY,
 builder_id TEXT NOT NULL UNIQUE REFERENCES builder_storage(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 layout_id TEXT NOT NULL REFERENCES storage_layouts(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 inputs_sha256 TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('planned','building','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(actor_uid,request_id)
);
CREATE TABLE public_base_build_files (
 build_id TEXT NOT NULL REFERENCES public_base_builds(id),
 position INTEGER NOT NULL CHECK(position>=0),
 name TEXT NOT NULL,
 sha256 TEXT NOT NULL,
 bytes INTEGER NOT NULL CHECK(bytes>0),
 attempt_id TEXT REFERENCES launch_attempts(id),
 guest_boot_id TEXT,
 checked_at TEXT,
 PRIMARY KEY(build_id,position),
 UNIQUE(build_id,name),
 CHECK((attempt_id IS NULL AND guest_boot_id IS NULL AND checked_at IS NULL) OR
       (attempt_id IS NOT NULL AND guest_boot_id IS NOT NULL AND checked_at IS NOT NULL))
);
CREATE TABLE public_base_build_runs (
 build_id TEXT NOT NULL REFERENCES public_base_builds(id),
 attempt_id TEXT NOT NULL REFERENCES launch_attempts(id),
 guest_boot_id TEXT NOT NULL,
 created_at TEXT NOT NULL,
 PRIMARY KEY(build_id,attempt_id)
);
CREATE TABLE public_base_build_pins (
 build_id TEXT PRIMARY KEY REFERENCES public_base_builds(id),
 attempt_id TEXT NOT NULL REFERENCES launch_attempts(id),
 guest_boot_id TEXT NOT NULL,
 checked_at TEXT NOT NULL
);
CREATE TRIGGER immutable_public_build_source BEFORE UPDATE ON public_base_builds WHEN
 OLD.id IS NOT NEW.id OR OLD.builder_id IS NOT NEW.builder_id OR OLD.machine_id IS NOT NEW.machine_id OR
 OLD.layout_id IS NOT NEW.layout_id OR OLD.actor_uid IS NOT NEW.actor_uid OR OLD.request_id IS NOT NEW.request_id OR
 OLD.inputs_sha256 IS NOT NEW.inputs_sha256 OR json_extract(OLD.record,'$.inputs') IS NOT json_extract(NEW.record,'$.inputs') OR
 json_extract(OLD.record,'$.review') IS NOT json_extract(NEW.record,'$.review') OR
 json_extract(OLD.record,'$.layout_sha256') IS NOT json_extract(NEW.record,'$.layout_sha256') OR
 (OLD.stage='ready' AND OLD.record IS NOT NEW.record)
 BEGIN SELECT RAISE(ABORT,'public build source is immutable');END;
CREATE TRIGGER retain_public_build BEFORE DELETE ON public_base_builds
 BEGIN SELECT RAISE(ABORT,'public build evidence is retained');END;
CREATE TRIGGER immutable_public_build_file BEFORE UPDATE ON public_base_build_files WHEN
 OLD.build_id IS NOT NEW.build_id OR OLD.position IS NOT NEW.position OR OLD.name IS NOT NEW.name OR
 OLD.sha256 IS NOT NEW.sha256 OR OLD.bytes IS NOT NEW.bytes OR OLD.attempt_id IS NOT NULL
 BEGIN SELECT RAISE(ABORT,'public build file is immutable after acknowledgement');END;
CREATE TRIGGER retain_public_build_file BEFORE DELETE ON public_base_build_files
 BEGIN SELECT RAISE(ABORT,'public build file evidence is retained');END;
CREATE TRIGGER immutable_public_build_run BEFORE UPDATE ON public_base_build_runs
 BEGIN SELECT RAISE(ABORT,'public build boot is immutable');END;
CREATE TRIGGER retain_public_build_run BEFORE DELETE ON public_base_build_runs
 BEGIN SELECT RAISE(ABORT,'public build boot evidence is retained');END;
CREATE TRIGGER immutable_public_build_pin BEFORE UPDATE ON public_base_build_pins
 BEGIN SELECT RAISE(ABORT,'public build pin is immutable');END;
CREATE TRIGGER retain_public_build_pin BEFORE DELETE ON public_base_build_pins
 BEGIN SELECT RAISE(ABORT,'public build pin evidence is retained');END;
CREATE TABLE public_base_data (
 id TEXT PRIMARY KEY,
 build_id TEXT NOT NULL UNIQUE REFERENCES public_base_builds(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 inputs_sha256 TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('planned','preparing','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 UNIQUE(actor_uid,request_id)
);
CREATE TABLE public_base_data_runs (
 data_id TEXT NOT NULL REFERENCES public_base_data(id),
 attempt_id TEXT NOT NULL REFERENCES launch_attempts(id),
 guest_boot_id TEXT NOT NULL,
 created_at TEXT NOT NULL,
 PRIMARY KEY(data_id,attempt_id)
);
CREATE TRIGGER immutable_public_data_source BEFORE UPDATE ON public_base_data WHEN
 OLD.id IS NOT NEW.id OR OLD.build_id IS NOT NEW.build_id OR OLD.actor_uid IS NOT NEW.actor_uid OR
 OLD.request_id IS NOT NEW.request_id OR OLD.inputs_sha256 IS NOT NEW.inputs_sha256 OR
 json_extract(OLD.record,'$.inputs') IS NOT json_extract(NEW.record,'$.inputs') OR
 json_extract(OLD.record,'$.review') IS NOT json_extract(NEW.record,'$.review') OR
 json_extract(OLD.record,'$.created_at') IS NOT json_extract(NEW.record,'$.created_at') OR
 (OLD.stage='ready' AND OLD.record IS NOT NEW.record)
 BEGIN SELECT RAISE(ABORT,'public data source is immutable');END;
CREATE TRIGGER retain_public_data BEFORE DELETE ON public_base_data
 BEGIN SELECT RAISE(ABORT,'public data evidence is retained');END;
CREATE TRIGGER immutable_public_data_run BEFORE UPDATE ON public_base_data_runs
 BEGIN SELECT RAISE(ABORT,'public data execution boot is immutable');END;
CREATE TRIGGER retain_public_data_run BEFORE DELETE ON public_base_data_runs
 BEGIN SELECT RAISE(ABORT,'public data execution boot evidence is retained');END;
CREATE TABLE application_base_publications (
 id TEXT PRIMARY KEY,candidate_id TEXT NOT NULL REFERENCES base_generations(id),
 campaign_id TEXT NOT NULL REFERENCES base_campaigns(id),
 previous_id TEXT REFERENCES application_base_publications(id),
 actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id));
CREATE TABLE application_base_head (
 slot INTEGER PRIMARY KEY CHECK(slot=1),publication_id TEXT NOT NULL UNIQUE REFERENCES application_base_publications(id));
CREATE TRIGGER publication_campaign_source BEFORE INSERT ON application_base_publications WHEN NOT EXISTS(
 SELECT 1 FROM base_campaigns c WHERE c.id=NEW.campaign_id
 AND c.candidate_id=NEW.candidate_id AND c.actor_uid=NEW.actor_uid)
 BEGIN SELECT RAISE(ABORT,'publication requires its retained campaign source');END;
CREATE TRIGGER immutable_base_publication_update BEFORE UPDATE ON application_base_publications
 BEGIN SELECT RAISE(ABORT,'application publication is immutable');END;
CREATE TRIGGER immutable_base_publication_delete BEFORE DELETE ON application_base_publications
 BEGIN SELECT RAISE(ABORT,'application publication is retained');END;
CREATE TRIGGER retained_application_head BEFORE DELETE ON application_base_head
 BEGIN SELECT RAISE(ABORT,'application head must move by publication');END;
CREATE TRIGGER immutable_clone_publication BEFORE UPDATE OF publication_id ON generation_clones WHEN OLD.publication_id IS NOT NEW.publication_id
BEGIN SELECT RAISE(ABORT,'clone publication is immutable');END;
CREATE TRIGGER clone_sealed_source BEFORE INSERT ON generation_clones WHEN
 (NEW.candidate_id IS NULL AND (NEW.publication_id IS NOT NULL OR EXISTS(SELECT 1 FROM disk_generations d WHERE d.id=NEW.generation_id AND d.owner_seal_id IS NOT NULL))) OR
 (NEW.candidate_id IS NOT NULL AND NOT EXISTS(
 SELECT 1 FROM base_generations b JOIN disk_generations d ON d.id=b.disk_generation_id JOIN machines m ON m.id=NEW.machine_id
 WHERE b.id=NEW.candidate_id AND d.id=NEW.generation_id AND d.owner_seal_id=b.capture_id AND d.stage='ready' AND (
 (NEW.publication_id IS NULL AND m.generation_id=b.id AND json_extract(m.spec,'$.purpose')='base-verification') OR
 (NEW.publication_id IS NOT NULL AND m.generation_id IS NULL AND json_extract(m.spec,'$.purpose')='generation-clone'
 AND EXISTS(SELECT 1 FROM application_base_publications p WHERE p.id=NEW.publication_id AND p.candidate_id=b.id)))))
BEGIN SELECT RAISE(ABORT,'sealed generation requires its typed candidate or publication admission');END;
CREATE TABLE disk_generation_retirements (
 id TEXT PRIMARY KEY,generation_id TEXT NOT NULL REFERENCES disk_generations(id),
 machine_id TEXT NOT NULL REFERENCES machines(id),actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('reviewing','removing','ready','cancelled')),
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id));
CREATE UNIQUE INDEX one_generation_retirement ON disk_generation_retirements(generation_id) WHERE stage<>'cancelled';
CREATE TRIGGER retained_generation_retirement BEFORE DELETE ON disk_generation_retirements BEGIN SELECT RAISE(ABORT,'retained generation retirement');END;
CREATE TRIGGER immutable_generation_retirement BEFORE UPDATE ON disk_generation_retirements WHEN
 NEW.id IS NOT OLD.id OR NEW.generation_id IS NOT OLD.generation_id OR NEW.machine_id IS NOT OLD.machine_id OR NEW.actor_uid IS NOT OLD.actor_uid OR NEW.request_id IS NOT OLD.request_id
 OR json_extract(NEW.record,'$.plan') IS NOT json_extract(OLD.record,'$.plan')
 OR json_extract(NEW.record,'$.request') IS NOT json_extract(OLD.record,'$.request')
 OR json_extract(NEW.record,'$.created_at') IS NOT json_extract(OLD.record,'$.created_at')
 OR (OLD.stage='reviewing' AND NEW.stage NOT IN ('reviewing','removing','cancelled'))
 OR (OLD.stage='removing' AND NEW.stage NOT IN ('removing','ready'))
 OR (OLD.stage IN ('ready','cancelled') AND NEW.record IS NOT OLD.record)
 BEGIN SELECT RAISE(ABORT,'immutable generation retirement binding');END;
CREATE TABLE application_restores (
 restore_id TEXT PRIMARY KEY REFERENCES portable_restores(id),
 machine_id TEXT NOT NULL UNIQUE REFERENCES machines(id),
 actor_uid INTEGER NOT NULL);
CREATE TABLE base_verifications (
 id TEXT PRIMARY KEY,
 generation_id TEXT NOT NULL REFERENCES base_generations(id),
 first_machine_id TEXT NOT NULL REFERENCES machines(id),
 first_root_id TEXT NOT NULL REFERENCES root_disks(id),
 second_machine_id TEXT REFERENCES machines(id),
 second_root_id TEXT REFERENCES root_disks(id),
 actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,
 stage TEXT NOT NULL CHECK(stage IN ('planned','abandoned')),
 record BLOB NOT NULL CHECK(json_valid(record)),
 storage_layout_id TEXT REFERENCES storage_layouts(id),
 UNIQUE(actor_uid,request_id),
 CHECK((second_machine_id IS NULL AND second_root_id IS NULL) OR
       (second_machine_id IS NOT NULL AND second_root_id IS NOT NULL AND first_machine_id<>second_machine_id AND first_root_id<>second_root_id))
);
CREATE TRIGGER immutable_verification_storage BEFORE UPDATE OF storage_layout_id ON base_verifications WHEN OLD.storage_layout_id IS NOT NEW.storage_layout_id
BEGIN SELECT RAISE(ABORT,'verification storage is immutable');END;
CREATE TRIGGER complete_verification_source BEFORE INSERT ON base_verifications WHEN
 (NEW.storage_layout_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM base_generations b JOIN disk_generations d ON d.id=b.disk_generation_id WHERE b.id=NEW.generation_id AND json_extract(d.record,'$.layout.id')=NEW.storage_layout_id)) OR
 (NEW.storage_layout_id IS NULL AND EXISTS(SELECT 1 FROM base_generations b WHERE b.id=NEW.generation_id AND b.disk_generation_id IS NOT NULL))
BEGIN SELECT RAISE(ABORT,'verification requires explicit complete source');END;
CREATE TRIGGER verification_gate_clones BEFORE INSERT ON base_verifications WHEN
 (NEW.second_machine_id IS NULL) <> (coalesce(json_extract(NEW.record,'$.gate'),'complete-campaign-v1')='local-gate-v1')
BEGIN SELECT RAISE(ABORT,'a local gate plan holds one clone and a complete campaign two');END;
CREATE TRIGGER immutable_verification_gate BEFORE UPDATE OF record ON base_verifications WHEN
 json_extract(OLD.record,'$.gate') IS NOT json_extract(NEW.record,'$.gate')
BEGIN SELECT RAISE(ABORT,'verification gate is immutable');END;
CREATE TABLE base_local_gate_members (
 campaign_id TEXT PRIMARY KEY REFERENCES base_campaigns(id),
 machine_id TEXT NOT NULL REFERENCES machines(id),layout_id TEXT NOT NULL,
 write_probe_id TEXT NOT NULL UNIQUE REFERENCES base_probes(id),
 write_release_id TEXT NOT NULL UNIQUE REFERENCES base_verification_releases(id),
 evidence_sha256 TEXT NOT NULL,
 FOREIGN KEY(layout_id,machine_id) REFERENCES storage_layouts(id,machine_id));
CREATE TRIGGER local_gate_member BEFORE INSERT ON base_local_gate_members WHEN NOT EXISTS(
 SELECT 1 FROM base_campaigns c JOIN base_verifications p ON p.id=c.plan_id
 JOIN base_probes w ON w.id=NEW.write_probe_id
 JOIN base_verification_releases wr ON wr.id=NEW.write_release_id
 WHERE c.id=NEW.campaign_id AND json_extract(c.record,'$.gate')='local-gate-v1' AND json_extract(p.record,'$.gate')='local-gate-v1'
 AND p.first_machine_id=NEW.machine_id AND p.second_machine_id IS NULL
 AND w.plan_id=c.plan_id AND w.machine_id=NEW.machine_id AND w.actor_uid=c.actor_uid
 AND w.phase='write' AND w.stage='checked'
 AND json_extract(w.record,'$.spec.volume_policy')='complete-volumes-v1' AND json_extract(w.record,'$.receipt.schema')=2
 AND wr.probe_id=w.id AND wr.actor_uid=c.actor_uid)
BEGIN SELECT RAISE(ABORT,'local gate requires its checked write proof and inactive release');END;
CREATE TRIGGER immutable_local_gate_member_update BEFORE UPDATE ON base_local_gate_members BEGIN SELECT RAISE(ABORT,'local gate member is immutable');END;
CREATE TRIGGER immutable_local_gate_member_delete BEFORE DELETE ON base_local_gate_members BEGIN SELECT RAISE(ABORT,'local gate member is retained');END;
CREATE TRIGGER campaign_member_gate BEFORE INSERT ON base_campaign_members WHEN EXISTS(
 SELECT 1 FROM base_campaigns c WHERE c.id=NEW.campaign_id AND json_extract(c.record,'$.gate')='local-gate-v1')
BEGIN SELECT RAISE(ABORT,'a local gate certificate has no campaign members');END;
CREATE TRIGGER campaign_plan_gate BEFORE INSERT ON base_campaigns WHEN
 coalesce(json_extract(NEW.record,'$.gate'),'complete-campaign-v1') IS NOT
 (SELECT coalesce(json_extract(p.record,'$.gate'),'complete-campaign-v1') FROM base_verifications p WHERE p.id=NEW.plan_id)
BEGIN SELECT RAISE(ABORT,'a certificate records its plan gate');END;
CREATE TRIGGER publication_campaign_gate BEFORE INSERT ON application_base_publications WHEN
 coalesce(json_extract(NEW.record,'$.gate'),'complete-campaign-v1') IS NOT
 (SELECT coalesce(json_extract(c.record,'$.gate'),'complete-campaign-v1') FROM base_campaigns c WHERE c.id=NEW.campaign_id)
BEGIN SELECT RAISE(ABORT,'a publication records the gate that certified it');END;
CREATE TABLE machine_captures (
 id TEXT PRIMARY KEY,machine_id TEXT NOT NULL REFERENCES machines(id),actor_uid INTEGER NOT NULL,
 request_id TEXT NOT NULL,name TEXT NOT NULL,generation_id TEXT,
 stage TEXT NOT NULL CHECK(stage IN ('planned','ready','retiring','retired')),
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id));
CREATE TRIGGER sealed_machine_capture BEFORE UPDATE ON machine_captures
 WHEN NEW.id<>OLD.id OR NEW.machine_id<>OLD.machine_id OR NEW.actor_uid<>OLD.actor_uid OR NEW.request_id<>OLD.request_id OR NEW.name<>OLD.name
 OR (OLD.generation_id IS NOT NULL AND NEW.generation_id IS NOT OLD.generation_id)
 OR (OLD.stage='ready' AND NEW.stage NOT IN ('ready','retiring'))
 OR (OLD.stage='retiring' AND NEW.stage NOT IN ('retiring','retired'))
 OR (OLD.stage='retired' AND NEW.record<>OLD.record)
 BEGIN SELECT RAISE(ABORT,'sealed machine capture');END;
CREATE TRIGGER retained_machine_capture BEFORE DELETE ON machine_captures BEGIN SELECT RAISE(ABORT,'retained machine capture');END;
CREATE TABLE capture_restores (
 id TEXT PRIMARY KEY,capture_id TEXT NOT NULL REFERENCES machine_captures(id),machine_id TEXT NOT NULL REFERENCES machines(id),
 actor_uid INTEGER NOT NULL,request_id TEXT NOT NULL,stage TEXT NOT NULL CHECK(stage IN ('rolling-back','ready')),
 record BLOB NOT NULL CHECK(json_valid(record)),UNIQUE(actor_uid,request_id));
CREATE UNIQUE INDEX one_pending_capture_restore ON capture_restores(machine_id) WHERE stage='rolling-back';
CREATE TRIGGER retained_capture_restore BEFORE DELETE ON capture_restores BEGIN SELECT RAISE(ABORT,'retained capture restore');END;
CREATE TABLE registry_identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1),id TEXT NOT NULL CHECK(length(id)=32));
CREATE TRIGGER immutable_registry_identity BEFORE UPDATE ON registry_identity BEGIN SELECT RAISE(ABORT,'immutable registry identity');END;
CREATE TRIGGER retained_registry_identity BEFORE DELETE ON registry_identity BEGIN SELECT RAISE(ABORT,'retained registry identity');END;
CREATE TABLE machine_broker_channels (
 machine_id TEXT PRIMARY KEY REFERENCES machines(id),actor_uid INTEGER NOT NULL,
 directory TEXT NOT NULL CHECK(length(directory) BETWEEN 2 AND 200),updated_at TEXT NOT NULL);
CREATE TRIGGER "generation_retirement_8c34d77a3d9c39364c80632b_INSERT" BEFORE INSERT ON "base_generations" WHEN EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."disk_generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_8c34d77a3d9c39364c80632b_UPDATE" BEFORE UPDATE OF "disk_generation_id" ON "base_generations" WHEN NEW."disk_generation_id" IS NOT OLD."disk_generation_id" AND EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."disk_generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_6a685c87c3247653d4d5bae3_INSERT" BEFORE INSERT ON "builder_seal_captures" WHEN EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."disk_generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_6a685c87c3247653d4d5bae3_UPDATE" BEFORE UPDATE OF "disk_generation_id" ON "builder_seal_captures" WHEN NEW."disk_generation_id" IS NOT OLD."disk_generation_id" AND EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."disk_generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_71a53c0d0df8ff42912538c1_INSERT" BEFORE INSERT ON "generation_clone_members" WHEN EXISTS(SELECT 1 FROM disk_generation_retirements r JOIN disk_generation_members m ON m.generation_id=r.generation_id WHERE r.stage<>'cancelled' AND m.id=NEW."source_snapshot_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_71a53c0d0df8ff42912538c1_UPDATE" BEFORE UPDATE OF "source_snapshot_id" ON "generation_clone_members" WHEN NEW."source_snapshot_id" IS NOT OLD."source_snapshot_id" AND EXISTS(SELECT 1 FROM disk_generation_retirements r JOIN disk_generation_members m ON m.generation_id=r.generation_id WHERE r.stage<>'cancelled' AND m.id=NEW."source_snapshot_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_17809686ee8f038d366a82eb_INSERT" BEFORE INSERT ON "generation_clones" WHEN EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_17809686ee8f038d366a82eb_UPDATE" BEFORE UPDATE OF "generation_id" ON "generation_clones" WHEN NEW."generation_id" IS NOT OLD."generation_id" AND EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_96b58b2ded68e8d4309a1574_INSERT" BEFORE INSERT ON "portable_export_volumes" WHEN EXISTS(SELECT 1 FROM disk_generation_retirements r JOIN disk_generation_members m ON m.generation_id=r.generation_id WHERE r.stage<>'cancelled' AND m.id=NEW."checkpoint_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_96b58b2ded68e8d4309a1574_UPDATE" BEFORE UPDATE OF "checkpoint_id" ON "portable_export_volumes" WHEN NEW."checkpoint_id" IS NOT OLD."checkpoint_id" AND EXISTS(SELECT 1 FROM disk_generation_retirements r JOIN disk_generation_members m ON m.generation_id=r.generation_id WHERE r.stage<>'cancelled' AND m.id=NEW."checkpoint_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_e5b26443838319afe3ad4d52_INSERT" BEFORE INSERT ON "portable_export_volumes" WHEN EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_e5b26443838319afe3ad4d52_UPDATE" BEFORE UPDATE OF "generation_id" ON "portable_export_volumes" WHEN NEW."generation_id" IS NOT OLD."generation_id" AND EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_58a81c463e22d12f716416a2_INSERT" BEFORE INSERT ON "portable_exports" WHEN EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."disk_generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_58a81c463e22d12f716416a2_UPDATE" BEFORE UPDATE OF "disk_generation_id" ON "portable_exports" WHEN NEW."disk_generation_id" IS NOT OLD."disk_generation_id" AND EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."disk_generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_be61cddcbf98b212fff74ef2_INSERT" BEFORE INSERT ON "saved_generations" WHEN EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."disk_generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
CREATE TRIGGER "generation_retirement_be61cddcbf98b212fff74ef2_UPDATE" BEFORE UPDATE OF "disk_generation_id" ON "saved_generations" WHEN NEW."disk_generation_id" IS NOT OLD."disk_generation_id" AND EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW."disk_generation_id") BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;
INSERT INTO machine_identity_allocator(singleton,next_vsock_cid) VALUES(1,3);
INSERT INTO registry_identity(singleton,id) VALUES(1,lower(hex(randomblob(16))));
