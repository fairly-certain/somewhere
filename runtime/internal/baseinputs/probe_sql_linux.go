//go:build linux

package baseinputs

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

const probeDatabaseName = "forge_runtime_verification"

type probeSQL func(context.Context, string, string) (string, error)
type probeDatabaseOwner struct {
	Schema     int    `json:"schema"`
	SpecSHA256 string `json:"spec_sha256"`
	OID        uint32 `json:"oid"`
}

// The root worker chooses this adapter from the reviewed local port. No caller
// supplies connection strings or SQL. setpriv preserves the admitted lease and
// process group without copying a login or PAM environment into psql.
func localProbeSQL(port int, lease *os.File) probeSQL {
	return func(ctx context.Context, db, sql string) (string, error) {
		if port < 1 || port > 65535 || db != "postgres" && db != probeDatabaseName {
			return "", baseverify.ErrInspection
		}
		command := runner.Command{Name: "/usr/bin/setpriv", Args: []string{"--reuid=postgres", "--regid=postgres", "--clear-groups", "--no-new-privs", "--", "/usr/bin/psql", "-X", "--no-password", "--quiet", "--tuples-only", "--no-align", "--set=ON_ERROR_STOP=1", "--host=/var/run/postgresql", "--port=" + strconv.Itoa(port), "--username=postgres", "--dbname=" + db, "--command=" + sql}, Env: map[string]string{"HOME": "/var/lib/postgresql", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "PGPASSFILE": os.DevNull, "PGSERVICEFILE": os.DevNull, "PGCONNECT_TIMEOUT": "15"}}
		result, err := inspectionCommand(ctx, command, lease)
		if err != nil {
			return "", errors.Join(errors.New("fixed local SQL probe command failed"), ctx.Err())
		}
		return strings.TrimSpace(string(result.Stdout)), nil
	}
}

func probeDatabaseOID(ctx context.Context, query probeSQL) (uint32, error) {
	value, err := query(ctx, "postgres", `BEGIN READ ONLY; SELECT CASE WHEN pg_get_userbyid(datdba)='postgres' AND NOT datistemplate AND datallowconn AND datconnlimit=-1 AND pg_encoding_to_char(encoding)='UTF8' AND datlocprovider='c' AND datcollate='C' AND datctype='C' AND datacl IS NULL AND dattablespace=(SELECT oid FROM pg_tablespace WHERE spcname='pg_default') AND NOT EXISTS(SELECT 1 FROM pg_db_role_setting WHERE setdatabase=d.oid) THEN oid::text ELSE 'foreign' END FROM pg_database d WHERE datname='forge_runtime_verification'; COMMIT;`)
	if err != nil {
		return 0, err
	}
	if value == "" {
		return 0, nil
	}
	oid, err := strconv.ParseUint(value, 10, 32)
	if err != nil || oid == 0 || strconv.FormatUint(oid, 10) != value {
		return 0, errors.New("local probe database attributes differ")
	}
	return uint32(oid), nil
}

// The exact root owner record must precede marker writes. An intent does not
// legitimise a database left by an unacknowledged CREATE or another operator.
func probeCloneDatabase(ctx context.Context, state *os.Root, write baseverify.ProbeSpec, machine string, writing bool, query probeSQL) (uint32, string, error) {
	own, err := write.Challenge.Clone(machine)
	if err != nil || write.Phase != "write" || len(write.WriteStepID) != 32 || strings.Trim(write.WriteStepID, "0123456789abcdef") != "" {
		return 0, "", baseverify.ErrInspection
	}
	durable, err := query(ctx, "postgres", `BEGIN READ ONLY; SELECT current_setting('fsync')='on' AND current_setting('full_page_writes')='on'; COMMIT;`)
	if err != nil || durable != "t" {
		return 0, "", errors.Join(errors.New("local PostgreSQL durability settings are disabled or unavailable"), err)
	}
	for _, name := range []string{"database-intent.json", "database-owner.json"} {
		if err := clearPending(state, name); err != nil {
			return 0, "", err
		}
	}
	raw, readErr := readOwnedSealingFile(state, "database-owner.json", 0o400, 0, 16384)
	var owner probeDatabaseOwner
	owned := readErr == nil
	if owned && (decode(raw, &owner) != nil || owner.Schema != 1 || owner.SpecSHA256 != write.SHA256() || owner.OID == 0) {
		return 0, "", baseverify.ErrInspection
	}
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return 0, "", readErr
	}
	oid, err := probeDatabaseOID(ctx, query)
	if err != nil {
		return 0, "", err
	}
	if owned {
		if oid != owner.OID {
			return 0, "", errors.New("local probe database lost its checked catalog identity")
		}
		if err := syncCloneReceipt(state, "database-owner.json"); err != nil {
			return 0, "", err
		}
	} else {
		if oid != 0 {
			return 0, "", errors.New("unowned local probe database; retain ambiguous creation for checked recovery")
		}
		if !writing {
			return 0, "", errors.New("cold SQL probe has no checked database owner")
		}
		intent := struct {
			Schema     int    `json:"schema"`
			SpecSHA256 string `json:"spec_sha256"`
		}{1, write.SHA256()}
		if raw, err := readOwnedSealingFile(state, "database-intent.json", 0o400, 0, 16384); err == nil {
			var stored struct {
				Schema     int    `json:"schema"`
				SpecSHA256 string `json:"spec_sha256"`
			}
			if decode(raw, &stored) != nil || stored != intent {
				return 0, "", baseverify.ErrInspection
			}
			if err := syncCloneReceipt(state, "database-intent.json"); err != nil {
				return 0, "", err
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if err := saveJSON(state, "database-intent.json", intent); err != nil {
				return 0, "", err
			}
		} else {
			return 0, "", err
		}
		if _, err := query(ctx, "postgres", `CREATE DATABASE forge_runtime_verification TEMPLATE template0 OWNER postgres ENCODING 'UTF8' LOCALE_PROVIDER libc LC_COLLATE 'C' LC_CTYPE 'C';`); err != nil {
			return 0, "", err
		}
		oid, err = probeDatabaseOID(ctx, query)
		if err != nil || oid == 0 {
			return 0, "", errors.Join(baseverify.ErrInspection, err)
		}
		owner = probeDatabaseOwner{Schema: 1, SpecSHA256: write.SHA256(), OID: oid}
		if err := saveJSON(state, "database-owner.json", owner); err != nil {
			return 0, "", err
		}
	}
	payload, err := json.Marshal(struct {
		Challenge baseverify.Challenge  `json:"challenge"`
		Clone     baseverify.ProbeClone `json:"clone"`
	}{write.Challenge, own})
	if err != nil {
		return 0, "", err
	}
	catalog, err := query(ctx, probeDatabaseName, probeCatalogSQL)
	if err != nil {
		return 0, "", err
	}
	if catalog == "empty" && writing {
		sql := `BEGIN; SET LOCAL synchronous_commit=on; CREATE TABLE public.probe (slot boolean NOT NULL DEFAULT true, payload text NOT NULL, CONSTRAINT probe_singleton CHECK(slot), CONSTRAINT probe_pkey PRIMARY KEY(slot)); INSERT INTO public.probe(slot,payload) VALUES(true,convert_from(decode('` + hex.EncodeToString(payload) + `','hex'),'UTF8')); COMMIT;`
		if _, err := query(ctx, probeDatabaseName, sql); err != nil {
			return 0, "", err
		}
		catalog, err = query(ctx, probeDatabaseName, probeCatalogSQL)
		if err != nil {
			return 0, "", err
		}
	}
	if catalog != "marker" {
		return 0, "", errors.New("local SQL probe catalog is missing or contains foreign objects")
	}
	actual, err := query(ctx, probeDatabaseName, `BEGIN READ ONLY; SELECT CASE WHEN count(*)=1 AND bool_and(slot) THEN min(payload) ELSE 'invalid probe rows' END FROM public.probe; COMMIT;`)
	if err != nil || actual != string(payload) {
		return 0, "", errors.Join(errors.New("local SQL probe contains a foreign or missing marker"), err)
	}
	after, err := probeDatabaseOID(ctx, query)
	if err != nil || after != owner.OID {
		return 0, "", errors.Join(baseverify.ErrInspection, err)
	}
	proof, err := canonicalPlan(struct {
		OID     uint32 `json:"oid"`
		Payload string `json:"payload"`
	}{owner.OID, string(payload)})
	if err != nil {
		return 0, "", err
	}
	return owner.OID, sum(proof), nil
}

// Inspect the closed reserved-database shape before selecting rows or executing
// a marker retry. Views, functions, RLS, triggers, domains and extra objects are
// refused, rather than becoming executable input to a privileged SQL session.
const probeCatalogSQL = `BEGIN READ ONLY;
WITH ns AS (SELECT oid FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname<>'information_schema'),
rels AS (SELECT c.* FROM pg_class c JOIN ns ON ns.oid=c.relnamespace),
attrs AS (SELECT a.* FROM pg_attribute a JOIN rels r ON r.oid=a.attrelid WHERE r.relname='probe' AND a.attnum>0),
cons AS (SELECT c.* FROM pg_constraint c JOIN ns ON ns.oid=c.connamespace),
shape AS (SELECT
 (SELECT count(*)=1 AND bool_and(nspname='public' AND pg_get_userbyid(nspowner)='pg_database_owner') FROM pg_namespace WHERE oid IN(SELECT oid FROM ns))
 AND (SELECT count(*)=1 AND bool_and(extname='plpgsql') FROM pg_extension)
 AND NOT EXISTS(SELECT 1 FROM pg_proc WHERE pronamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_operator WHERE oprnamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_collation WHERE collnamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_conversion WHERE connamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_opclass WHERE opcnamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_opfamily WHERE opfnamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_ts_config WHERE cfgnamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_ts_dict WHERE dictnamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_ts_parser WHERE prsnamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_ts_template WHERE tmplnamespace IN(SELECT oid FROM ns))
 AND NOT EXISTS(SELECT 1 FROM pg_event_trigger)
 AND NOT EXISTS(SELECT 1 FROM pg_foreign_server)
 AND NOT EXISTS(SELECT 1 FROM pg_foreign_data_wrapper)
 AND NOT EXISTS(SELECT 1 FROM pg_publication)
 AND NOT EXISTS(SELECT 1 FROM pg_subscription) AS base)
SELECT CASE
 WHEN NOT coalesce(base,false) THEN 'foreign'
 WHEN NOT EXISTS(SELECT 1 FROM rels) AND NOT EXISTS(SELECT 1 FROM pg_type WHERE typnamespace IN(SELECT oid FROM ns)) THEN 'empty'
 WHEN (SELECT count(*)=2 AND bool_and(relpersistence='p' AND pg_get_userbyid(relowner)='postgres' AND NOT relrowsecurity AND NOT relforcerowsecurity AND relacl IS NULL AND reloptions IS NULL AND ((relname='probe' AND relkind='r' AND NOT relispartition) OR (relname='probe_pkey' AND relkind='i'))) FROM rels)
 AND (SELECT count(*)=2 AND bool_and(NOT attisdropped AND attnotnull AND attidentity='' AND attgenerated='' AND attacl IS NULL AND atttypmod=-1 AND attoptions IS NULL AND attfdwoptions IS NULL AND ((attnum=1 AND attname='slot' AND atttypid='boolean'::regtype AND atthasdef) OR (attnum=2 AND attname='payload' AND atttypid='text'::regtype AND NOT atthasdef))) FROM attrs)
 AND (SELECT count(*)=1 AND bool_and(a.adnum=1 AND pg_get_expr(a.adbin,a.adrelid)='true') FROM pg_attrdef a JOIN rels r ON r.oid=a.adrelid)
 AND (SELECT count(*)=2 AND bool_and(convalidated AND NOT condeferrable AND NOT condeferred AND conrelid=to_regclass('public.probe') AND ((conname='probe_singleton' AND pg_get_constraintdef(oid)='CHECK (slot)') OR (conname='probe_pkey' AND pg_get_constraintdef(oid)='PRIMARY KEY (slot)'))) FROM cons)
 AND (SELECT count(*)=2 AND bool_and(pg_get_userbyid(typowner)='postgres' AND (typname='probe' AND typtype='c' AND typrelid=to_regclass('public.probe') OR typname='_probe' AND typelem=to_regtype('public.probe'))) FROM pg_type WHERE typnamespace IN(SELECT oid FROM ns))
 AND (SELECT count(*)=1 AND bool_and(indisprimary AND indisunique AND indisvalid AND indisready AND pg_get_indexdef(indexrelid)='CREATE UNIQUE INDEX probe_pkey ON public.probe USING btree (slot)') FROM pg_index WHERE indrelid IN(SELECT oid FROM rels))
 AND NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid IN(SELECT oid FROM rels))
 AND NOT EXISTS(SELECT 1 FROM pg_policy WHERE polrelid IN(SELECT oid FROM rels))
 AND NOT EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class IN(SELECT oid FROM rels))
 AND NOT EXISTS(SELECT 1 FROM pg_inherits WHERE inhrelid IN(SELECT oid FROM rels) OR inhparent IN(SELECT oid FROM rels))
 THEN 'marker' ELSE 'foreign' END FROM shape;
COMMIT;`
