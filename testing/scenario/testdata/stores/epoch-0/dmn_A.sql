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
INSERT INTO "decisions" VALUES ('dec_01M6GYS6C086KPY0JTMQCM45JK','op_01M6GYS6C0GS6SFFMMM396CZV0','sha256:9dd7e08504278c4ae87f93a455f984dfd5700710962181d77d3d82fa3da80508','{"decision":"dec_01M6GYS6C086KPY0JTMQCM45JK","question":{"principal":"dmn_01M6GYS6C04928DRQ4K8J53X6K","action":"kernel.daemon.lifetime.v1","resources":[],"destination":null},"layers":[{"layer":"default","source":"builtin@scenario","generation":"sha256:635c41ef4d338068663b1809d64dc8d591a87d78139d0babd513912f8e89c69d","matched":[{"id":"daemon-runs-its-own-kernel-operations","effect":"allow","matched_on":{"principal":"dmn_*","action":["kernel.daemon.lifetime.v1","kernel.daemon.heartbeat.v1","kernel.daemon.quarantine.v1","kernel.delegation.proxy.v1","kernel.log.*","kernel.module.*"]}}],"not_matched":[{"id":"reads-allow","failed_on":"effect_class"},{"id":"agents-do-not-raise-a-module-class","failed_on":"principal"},{"id":"a-person-raises-a-module-class","failed_on":"principal"},{"id":"writes-ask","failed_on":"principal"},{"id":"people-and-agents-do-not-run-daemon-operations","failed_on":"principal"},{"id":"no-secrets-to-model-providers","failed_on":"action"},{"id":"daemon-sleeps-idle-machines","failed_on":"action"},{"id":"daemon-resets-pool-members","failed_on":"action"},{"id":"project-requires-trust-ask","failed_on":"action"}],"running_outcome":"allow"},{"layer":"saved","source":"scenario saved_approvals","generation":"sha256:b96fea0522d8d6b00e236093ae3de4a947ec989d0451ff3d87fb2e2feea18f22","running_outcome":"allow"}],"outcome":"allow","evaluated_at":"2026-11-03T15:00:00Z","evaluator":{"fold":"sha256:77d354f18fd9dddcd140c2a931879eef4b72958b6fb786fb5f27ee3769ece1af","pure":true}}');
INSERT INTO "decisions" VALUES ('dec_01M6GYS6C0EM2FBPF0XCQ8JSEQ','op_01M6GYS6C0KVET29HX0CAKGMEC','sha256:9dd7e08504278c4ae87f93a455f984dfd5700710962181d77d3d82fa3da80508','{"decision":"dec_01M6GYS6C0EM2FBPF0XCQ8JSEQ","question":{"principal":"dmn_01M6GYS6C04928DRQ4K8J53X6K","action":"kernel.resource.own.v1","resources":["apple/sample-a"],"destination":null},"layers":[{"layer":"default","source":"builtin@scenario","generation":"sha256:635c41ef4d338068663b1809d64dc8d591a87d78139d0babd513912f8e89c69d","matched":[],"not_matched":[{"id":"reads-allow","failed_on":"effect_class"},{"id":"agents-do-not-raise-a-module-class","failed_on":"principal"},{"id":"a-person-raises-a-module-class","failed_on":"principal"},{"id":"writes-ask","failed_on":"principal"},{"id":"daemon-runs-its-own-kernel-operations","failed_on":"action"},{"id":"people-and-agents-do-not-run-daemon-operations","failed_on":"principal"},{"id":"no-secrets-to-model-providers","failed_on":"action"},{"id":"daemon-sleeps-idle-machines","failed_on":"action"},{"id":"daemon-resets-pool-members","failed_on":"action"},{"id":"project-requires-trust-ask","failed_on":"action"}],"running_outcome":"none"},{"layer":"saved","source":"scenario saved_approvals","generation":"sha256:b96fea0522d8d6b00e236093ae3de4a947ec989d0451ff3d87fb2e2feea18f22","running_outcome":"none"}],"outcome":"deny","evaluated_at":"2026-11-03T15:00:00Z","evaluator":{"fold":"sha256:77d354f18fd9dddcd140c2a931879eef4b72958b6fb786fb5f27ee3769ece1af","pure":true}}');
INSERT INTO "decisions" VALUES ('dec_01M6GYS6C0N4HK8RPYNMZP5B3G','op_01M6GYS6C06FCW6SP6Z4JP96W6','sha256:9dd7e08504278c4ae87f93a455f984dfd5700710962181d77d3d82fa3da80508','{"decision":"dec_01M6GYS6C0N4HK8RPYNMZP5B3G","question":{"principal":"example@mac","action":"machine.start.v1","effect_class":"reconcilable_write","resources":["apple/sample-a"],"destination":null,"intent":{"parent":null,"key":"start-1"}},"layers":[{"layer":"default","source":"builtin@scenario","generation":"sha256:635c41ef4d338068663b1809d64dc8d591a87d78139d0babd513912f8e89c69d","matched":[{"id":"writes-ask","effect":"ask","matched_on":{"principal":["*@*","agent:*"],"effect_class":["idempotent_write","reconcilable_write","non_replayable"]}}],"not_matched":[{"id":"reads-allow","failed_on":"effect_class"},{"id":"agents-do-not-raise-a-module-class","failed_on":"principal"},{"id":"a-person-raises-a-module-class","failed_on":"action"},{"id":"daemon-runs-its-own-kernel-operations","failed_on":"principal"},{"id":"people-and-agents-do-not-run-daemon-operations","failed_on":"action"},{"id":"no-secrets-to-model-providers","failed_on":"action"},{"id":"daemon-sleeps-idle-machines","failed_on":"principal"},{"id":"daemon-resets-pool-members","failed_on":"principal"},{"id":"project-requires-trust-ask","failed_on":"action"}],"running_outcome":"ask"},{"layer":"saved","source":"scenario saved_approvals","generation":"sha256:b96fea0522d8d6b00e236093ae3de4a947ec989d0451ff3d87fb2e2feea18f22","candidates":[{"pattern":"machine.* for example@mac on apple/sample-a, evidence/sample-b","covers":true,"satisfies":true}],"running_outcome":"allow"}],"outcome":"allow","evaluated_at":"2026-11-03T15:00:00Z","evaluator":{"fold":"sha256:77d354f18fd9dddcd140c2a931879eef4b72958b6fb786fb5f27ee3769ece1af","pure":true}}');
INSERT INTO "entries" VALUES (1,1,'op_01M6GYS6C0GS6SFFMMM396CZV0','accepted','2026-11-03T15:00:00.000Z','{"capability":"kernel.daemon.lifetime.v1","decision":"dec_01M6GYS6C086KPY0JTMQCM45JK","key":"lifetime-1","payload_digest":"sha256:4fcd38d073f5110b5c8185ba96698f2acc2bb2fdee8227346d78726827eaf496","pinned":{"build":"dev","daemon_epoch":1,"policy":"sha256:9dd7e08504278c4ae87f93a455f984dfd5700710962181d77d3d82fa3da80508","registry":1},"principal":"dmn_01M6GYS6C04928DRQ4K8J53X6K"}');
INSERT INTO "entries" VALUES (2,1,'op_01M6GYS6C0GS6SFFMMM396CZV0','intent','2026-11-03T15:00:00.000Z','{"arguments":{"build":"dev","epoch":1},"effect":"non_replayable","parent":null}');
INSERT INTO "entries" VALUES (3,1,'op_01M6GYS6C0GS6SFFMMM396CZV0','admitted','2026-11-03T15:00:00.000Z','{"intent":"wait","policy":"any","subjects":[{"satisfied":false,"subject":"give-way:dmn_01M6GYS6C04928DRQ4K8J53X6K"}]}');
INSERT INTO "entries" VALUES (4,1,'op_01M6GYS6C0KVET29HX0CAKGMEC','accepted','2026-11-03T15:00:00.000Z','{"capability":"kernel.resource.own.v1","decision":"dec_01M6GYS6C0EM2FBPF0XCQ8JSEQ","key":"owner/resource/apple/sample-a","payload_digest":"sha256:b8bc0cba723a294193d8de29dc80ec34127434553d2944a5a051d569d3c7d095","pinned":{"build":"dev","daemon_epoch":1,"policy":"sha256:9dd7e08504278c4ae87f93a455f984dfd5700710962181d77d3d82fa3da80508","registry":1},"principal":"dmn_01M6GYS6C04928DRQ4K8J53X6K"}');
INSERT INTO "entries" VALUES (5,1,'op_01M6GYS6C0KVET29HX0CAKGMEC','intent','2026-11-03T15:00:00.000Z','{"arguments":{"id":"apple/sample-a","kind":"resource"},"effect":"non_replayable","leases":["ls_01M6GYS6C026GCMV42FKNYNDMH"],"parent":null}');
INSERT INTO "entries" VALUES (6,1,'op_01M6GYS6C0KVET29HX0CAKGMEC','admitted','2026-11-03T15:00:00.000Z','{"intent":"wait","policy":"any","purpose":"owns apple/sample-a","subjects":[{"satisfied":false,"subject":"resource:apple/sample-a:released"}]}');
INSERT INTO "entries" VALUES (7,1,'op_01M6GYS6C06FCW6SP6Z4JP96W6','accepted','2026-11-03T15:00:00.000Z','{"capability":"machine.start.v1","decision":"dec_01M6GYS6C0N4HK8RPYNMZP5B3G","key":"start-1","payload_digest":"sha256:0bb745b20edff62c86d8394dac4a246e0c1c0df46f0f4f08f51961e929829eb8","pinned":{"daemon_epoch":1,"policy":"sha256:9dd7e08504278c4ae87f93a455f984dfd5700710962181d77d3d82fa3da80508","recovery":"sha256:dabdedada46726c1ad7c94b345d0368eee399d69aff45b6d9f6376d24bfcaf75","registry":1,"schema_in":"sha256:113157b2c3a0aa1c6ab766f0307fc6f221658fb4f69fc0e5b80b53526a3ee98f","schema_out":"sha256:a2c799262a3ce3c19ef5cdd983bf3d12b43ab3c426227091b909dcb7054738c0"},"principal":"example@mac"}');
INSERT INTO "entries" VALUES (8,1,'op_01M6GYS6C06FCW6SP6Z4JP96W6','intent','2026-11-03T15:00:00.000Z','{"arguments":{"machine":"apple/sample-a"},"effect":"reconcilable_write","expires":"2026-11-10T15:00:00Z","leases":["ls_01M6GYS6C0JXG6JHDQMR6295D8"],"owner":"op_01M6GYS6C0KVET29HX0CAKGMEC","parent":null}');
INSERT INTO "entries" VALUES (9,1,'op_01M6GYS6C06FCW6SP6Z4JP96W6','effect_begun','2026-11-03T15:00:00.000Z','{"provider":"fake-apple","restart":0,"worker":"dmn_01M6GYS6C04928DRQ4K8J53X6K/1"}');
INSERT INTO "entries" VALUES (10,1,'op_01M6GYS6C06FCW6SP6Z4JP96W6','receipt','2026-11-03T15:00:00.000Z','{"disposition":"pending","native":{"error":"SW_PROVIDER_FAILED: fake-apple cannot be reached to look the attempt up"},"observation":{"budget_ends":"2026-11-03T15:10:00Z","fence":1,"read_as_pending":"lookup_failed","restart":0},"provider":"fake-apple"}');
INSERT INTO "entries" VALUES (11,1,'op_01M6GYS6C06FCW6SP6Z4JP96W6','admitted','2026-11-03T15:00:00.000Z','{"intent":"wait","policy":"any","subjects":[{"satisfied":false,"subject":"time:2026-11-03T15:00:10Z"}],"until":"2026-11-03T15:00:10Z"}');
INSERT INTO "epochs" VALUES (1,'dmn_01M6GYS6C04928DRQ4K8J53X6K','2026-11-03T15:00:00Z','op_01M6GYS6C0GS6SFFMMM396CZV0');
INSERT INTO "fences" VALUES ('resource','apple/sample-a',2);
INSERT INTO "fences" VALUES ('busy','op_01M6GYS6C06FCW6SP6Z4JP96W6',1);
INSERT INTO "intent_keys" VALUES ('root:dmn_01M6GYS6C04928DRQ4K8J53X6K','lifetime-1','op_01M6GYS6C0GS6SFFMMM396CZV0','sha256:4fcd38d073f5110b5c8185ba96698f2acc2bb2fdee8227346d78726827eaf496',NULL);
INSERT INTO "intent_keys" VALUES ('root:dmn_01M6GYS6C04928DRQ4K8J53X6K','owner/resource/apple/sample-a','op_01M6GYS6C0KVET29HX0CAKGMEC','sha256:b8bc0cba723a294193d8de29dc80ec34127434553d2944a5a051d569d3c7d095',NULL);
INSERT INTO "intent_keys" VALUES ('root:example@mac','start-1','op_01M6GYS6C06FCW6SP6Z4JP96W6','sha256:0bb745b20edff62c86d8394dac4a246e0c1c0df46f0f4f08f51961e929829eb8','2026-11-10T15:00:00.000Z');
INSERT INTO "leases" VALUES ('ls_01M6GYS6C026GCMV42FKNYNDMH','{"id":"ls_01M6GYS6C026GCMV42FKNYNDMH","resource":{"kind":"resource","id":"apple/sample-a","generation":0},"holder":"op_01M6GYS6C0KVET29HX0CAKGMEC","mode":"owner","acquired_at":"2026-11-03T15:00:00Z","expires":"2026-11-04T15:00:00Z","fence":1,"fenced":false,"under":null,"waiting":[],"ttl_seconds":86400}');
INSERT INTO "leases" VALUES ('ls_01M6GYS6C0JXG6JHDQMR6295D8','{"id":"ls_01M6GYS6C0JXG6JHDQMR6295D8","resource":{"kind":"resource","id":"apple/sample-a","generation":0},"holder":"op_01M6GYS6C06FCW6SP6Z4JP96W6","mode":"exclusive_write","acquired_at":"2026-11-03T15:00:00Z","expires":"2026-11-03T15:10:00Z","fence":2,"fenced":false,"under":["ls_01M6GYS6C026GCMV42FKNYNDMH",1],"waiting":[],"ttl_seconds":600}');
INSERT INTO "leases" VALUES ('ls_01M6GYS6C0EQJDPDFA9FF8NWR3','{"id":"ls_01M6GYS6C0EQJDPDFA9FF8NWR3","resource":{"kind":"busy","id":"op_01M6GYS6C06FCW6SP6Z4JP96W6","generation":0},"holder":"op_01M6GYS6C06FCW6SP6Z4JP96W6","mode":"busy","acquired_at":"2026-11-03T15:00:00Z","expires":"2026-11-03T15:05:00Z","fence":1,"fenced":false,"under":null,"waiting":[],"ttl_seconds":300}');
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
INSERT INTO "outbox" VALUES (4,4);
INSERT INTO "outbox" VALUES (5,5);
INSERT INTO "outbox" VALUES (6,6);
INSERT INTO "outbox" VALUES (7,7);
INSERT INTO "outbox" VALUES (8,8);
INSERT INTO "outbox" VALUES (9,9);
INSERT INTO "outbox" VALUES (10,10);
INSERT INTO "outbox" VALUES (11,11);
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence VALUES ('entries', 11);
INSERT INTO sqlite_sequence VALUES ('outbox', 11);
