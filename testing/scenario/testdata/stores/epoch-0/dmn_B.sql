PRAGMA application_id = 1398228034;
CREATE TABLE artifacts (
    ref TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    content TEXT NOT NULL,
    format TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    body BLOB NOT NULL,
    retained_at TEXT NOT NULL,
    owner TEXT NOT NULL,
    derived_from TEXT,
    UNIQUE (operation, content)
) STRICT;
CREATE TABLE buckets (key TEXT PRIMARY KEY, body TEXT NOT NULL) STRICT;
CREATE TABLE consumer_cursors (
    context_id TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    stream_name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    cursor TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (context_id, bundle_id, stream_name)
) STRICT;
CREATE TABLE decisions (
    id TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    generation TEXT NOT NULL,
    body TEXT NOT NULL
) STRICT;
CREATE TABLE entries (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    operation TEXT NOT NULL,
    kind TEXT NOT NULL,
    at TEXT NOT NULL,
    body TEXT NOT NULL
) STRICT;
CREATE TABLE epochs (
    epoch INTEGER PRIMARY KEY,
    daemon TEXT NOT NULL,
    began_at TEXT NOT NULL,
    lifetime TEXT NOT NULL
) STRICT;
CREATE TABLE fences (
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    fence INTEGER NOT NULL,
    PRIMARY KEY (kind, id)
) STRICT;
CREATE TABLE intent_keys (
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    operation TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    expires_at TEXT,
    PRIMARY KEY (scope, key)
) STRICT;
CREATE TABLE leases (id TEXT PRIMARY KEY, body TEXT NOT NULL) STRICT;
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE outbox (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    seq INTEGER NOT NULL UNIQUE REFERENCES entries (seq)
) STRICT;
CREATE TABLE views (name TEXT PRIMARY KEY, body TEXT NOT NULL) STRICT;
CREATE INDEX artifacts_derived_from ON artifacts (derived_from) WHERE derived_from IS NOT NULL;
CREATE INDEX decisions_operation ON decisions (operation);
CREATE INDEX entries_operation ON entries (operation, seq);
CREATE INDEX intent_keys_operation ON intent_keys (operation);
INSERT INTO "decisions" VALUES ('dec_01M6GYS6C0JQCDF1840XXGK70F','op_01M6GYS6C04GCB5P0MQQMY80QA','sha256:9dd7e08504278c4ae87f93a455f984dfd5700710962181d77d3d82fa3da80508','{"decision":"dec_01M6GYS6C0JQCDF1840XXGK70F","question":{"principal":"dmn_01M6GYS6C09CNPVBXEBEV2Z0BT","action":"kernel.daemon.lifetime.v1","resources":[],"destination":null},"layers":[{"layer":"default","source":"builtin@scenario","generation":"sha256:635c41ef4d338068663b1809d64dc8d591a87d78139d0babd513912f8e89c69d","matched":[{"id":"daemon-runs-its-own-kernel-operations","effect":"allow","matched_on":{"principal":"dmn_*","action":["kernel.daemon.lifetime.v1","kernel.daemon.heartbeat.v1","kernel.daemon.quarantine.v1","kernel.delegation.proxy.v1","kernel.log.*","kernel.module.*"]}}],"not_matched":[{"id":"reads-allow","failed_on":"effect_class"},{"id":"agents-do-not-raise-a-module-class","failed_on":"principal"},{"id":"a-person-raises-a-module-class","failed_on":"principal"},{"id":"writes-ask","failed_on":"principal"},{"id":"people-and-agents-do-not-run-daemon-operations","failed_on":"principal"},{"id":"no-secrets-to-model-providers","failed_on":"action"},{"id":"daemon-sleeps-idle-machines","failed_on":"action"},{"id":"daemon-resets-pool-members","failed_on":"action"},{"id":"project-requires-trust-ask","failed_on":"action"}],"running_outcome":"allow"},{"layer":"saved","source":"scenario saved_approvals","generation":"sha256:b96fea0522d8d6b00e236093ae3de4a947ec989d0451ff3d87fb2e2feea18f22","running_outcome":"allow"}],"outcome":"allow","evaluated_at":"2026-11-03T15:00:00Z","evaluator":{"fold":"sha256:77d354f18fd9dddcd140c2a931879eef4b72958b6fb786fb5f27ee3769ece1af","pure":true}}');
INSERT INTO "entries" VALUES (1,1,'op_01M6GYS6C04GCB5P0MQQMY80QA','accepted','2026-11-03T15:00:00.000Z','{"capability":"kernel.daemon.lifetime.v1","decision":"dec_01M6GYS6C0JQCDF1840XXGK70F","key":"lifetime-1","payload_digest":"sha256:4fcd38d073f5110b5c8185ba96698f2acc2bb2fdee8227346d78726827eaf496","pinned":{"build":"dev","daemon_epoch":1,"policy":"sha256:9dd7e08504278c4ae87f93a455f984dfd5700710962181d77d3d82fa3da80508","registry":1},"principal":"dmn_01M6GYS6C09CNPVBXEBEV2Z0BT"}');
INSERT INTO "entries" VALUES (2,1,'op_01M6GYS6C04GCB5P0MQQMY80QA','intent','2026-11-03T15:00:00.000Z','{"arguments":{"build":"dev","epoch":1},"effect":"non_replayable","parent":null}');
INSERT INTO "entries" VALUES (3,1,'op_01M6GYS6C04GCB5P0MQQMY80QA','admitted','2026-11-03T15:00:00.000Z','{"intent":"wait","policy":"any","subjects":[{"satisfied":false,"subject":"give-way:dmn_01M6GYS6C09CNPVBXEBEV2Z0BT"}]}');
INSERT INTO "epochs" VALUES (1,'dmn_01M6GYS6C09CNPVBXEBEV2Z0BT','2026-11-03T15:00:00Z','op_01M6GYS6C04GCB5P0MQQMY80QA');
INSERT INTO "intent_keys" VALUES ('root:dmn_01M6GYS6C09CNPVBXEBEV2Z0BT','lifetime-1','op_01M6GYS6C04GCB5P0MQQMY80QA','sha256:4fcd38d073f5110b5c8185ba96698f2acc2bb2fdee8227346d78726827eaf496',NULL);
INSERT INTO "meta" VALUES ('schema:entries','sha256:5cee71d9742e879d634d760739a0f89ee6199da4b459a93cc47218a50d0c92b5');
INSERT INTO "meta" VALUES ('additions:entries','["/$defs/accepted/properties#context","/$defs/accepted/properties#cause_cursor","/$defs/accepted/properties#hops","/$defs/accepted/properties#borrowed_leases","/$defs/admitted/properties#borrowed_leases","/$defs/result/properties#diagnostic_artifact","/$defs/result/properties#output_artifact"]');
INSERT INTO "meta" VALUES ('schema:outbox','sha256:4f5321f2a6e20936de808e44c83d43c8a89039c317e20dd3aa557ceef50dec9a');
INSERT INTO "meta" VALUES ('schema:artifacts','sha256:d0590e2cb828cd8e59ed69a0fcc18369047ea9877753c97d6afa59c9dc7be245');
INSERT INTO "meta" VALUES ('schema:leases','sha256:8553da2d96ed1f38ba8a5dd4cefd5b0c0b0cccca3ae4c21928cc1add64571072');
INSERT INTO "meta" VALUES ('schema:fences','sha256:a74cf8d555349a7c036fdd301464409d998cb4d58f7e2096580fdcd6fd093cf4');
INSERT INTO "meta" VALUES ('schema:buckets','sha256:ba951f85a05d79494fd7f5b885b6dcafe7cff674345013733c9d8211467e29ef');
INSERT INTO "meta" VALUES ('schema:epochs','sha256:ba8ec2015b4d733982f57ab53bcd918ccefbda1901b675758061eeb3374f0e29');
INSERT INTO "meta" VALUES ('schema:decisions','sha256:c659e212195431a3a93fd5b655071a4d1a17fa73cea8f7ddf60be2b27bee8add');
INSERT INTO "meta" VALUES ('schema:views','sha256:c670a28df6b5c6b379c686456a93b61dbd202e176b794d95141ba593c5c8ecf6');
INSERT INTO "meta" VALUES ('auxiliary:intent_keys','1');
INSERT INTO "meta" VALUES ('auxiliary:decisions_operation_idx','1');
INSERT INTO "meta" VALUES ('auxiliary:consumer_cursors','1');
INSERT INTO "outbox" VALUES (1,1);
INSERT INTO "outbox" VALUES (2,2);
INSERT INTO "outbox" VALUES (3,3);
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence VALUES ('entries', 3);
INSERT INTO sqlite_sequence VALUES ('outbox', 3);
