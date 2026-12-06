package machined

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

type generationConsumer struct {
	table, column string
	member        bool
}

type generationQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// Resource ownership follows actual foreign keys, including member-only
// consumers. Unknown future consumers retain their sources by default.
func generationConsumers(ctx context.Context, q generationQueryer) ([]generationConsumer, error) {
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT s.name,f."from",
 CASE WHEN f."table"='disk_generation_members' AND (f."to"='id' OR f."to"='') THEN 1 ELSE 0 END
 FROM sqlite_schema s JOIN pragma_foreign_key_list(s.name) f
 WHERE s.type='table' AND s.name NOT IN ('disk_generation_members','disk_generation_retirements')
 AND ((f."table"='disk_generations' AND (f."to"='id' OR f."to"=''))
 OR (f."table"='disk_generation_members' AND f."to" IN ('id','generation_id','')))
 ORDER BY 1,2,3`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []generationConsumer{}
	for rows.Next() {
		var c generationConsumer
		if err := rows.Scan(&c.table, &c.column, &c.member); err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, rows.Err()
}

func generationSQLIdentifier(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}

func (c generationConsumer) predicate(prefix string) string {
	column := prefix + generationSQLIdentifier(c.column)
	if c.member {
		return column + ` IN (SELECT id FROM disk_generation_members WHERE generation_id=?)`
	}
	return column + `=?`
}

// Called when the schema is created so a later foreign-key consumer also gets
// the same insert/rebind fence without a second hand-maintained inventory.
func installGenerationRetirementGuards(ctx context.Context, tx *sql.Tx) error {
	items, err := generationConsumers(ctx, tx)
	if err != nil {
		return err
	}
	for _, c := range items {
		key := c.table + "\x00" + c.column
		if c.member {
			key += "\x00member"
		}
		name := "generation_retirement_" + digest([]byte(key))[:24]
		condition := `EXISTS(SELECT 1 FROM disk_generation_retirements r WHERE r.stage<>'cancelled' AND r.generation_id=NEW.` + generationSQLIdentifier(c.column) + `)`
		if c.member {
			condition = `EXISTS(SELECT 1 FROM disk_generation_retirements r JOIN disk_generation_members m ON m.generation_id=r.generation_id WHERE r.stage<>'cancelled' AND m.id=NEW.` + generationSQLIdentifier(c.column) + `)`
		}
		for _, operation := range []string{"INSERT", "UPDATE"} {
			clause := operation
			when := condition
			if operation == "UPDATE" {
				clause += " OF " + generationSQLIdentifier(c.column)
				when = "NEW." + generationSQLIdentifier(c.column) + " IS NOT OLD." + generationSQLIdentifier(c.column) + " AND " + condition
			}
			query := fmt.Sprintf(`CREATE TRIGGER IF NOT EXISTS %s BEFORE %s ON %s WHEN %s BEGIN SELECT RAISE(ABORT,'disk generation is retiring');END;`, generationSQLIdentifier(name+"_"+operation), clause, generationSQLIdentifier(c.table), when)
			if _, err := tx.ExecContext(ctx, query); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Registry) generationRetirementReferences(ctx context.Context, id string) error {
	items, err := generationConsumers(ctx, r.db)
	if err != nil {
		return err
	}
	exports, clones := map[string]bool{}, map[string]bool{}
	for _, c := range items {
		idColumn := ""
		switch c.table + "." + c.column {
		case "portable_exports.disk_generation_id", "generation_clones.generation_id":
			idColumn = "id"
		case "portable_export_volumes.generation_id", "portable_export_volumes.checkpoint_id":
			idColumn = "export_id"
		case "generation_clone_members.source_snapshot_id":
			idColumn = "clone_id"
		}
		if idColumn == "" {
			var retained bool
			if err := r.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM "+generationSQLIdentifier(c.table)+" WHERE "+c.predicate("")+")", id).Scan(&retained); err != nil {
				return err
			}
			if retained {
				return ErrGenerationRetirement
			}
			continue
		}
		rows, err := r.db.QueryContext(ctx, "SELECT DISTINCT "+generationSQLIdentifier(idColumn)+" FROM "+generationSQLIdentifier(c.table)+" WHERE "+c.predicate(""), id)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var owner string
			if err := rows.Scan(&owner); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, owner)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, owner := range ids {
			if c.table == "portable_exports" || c.table == "portable_export_volumes" {
				if exports[owner] {
					continue
				}
				var stage string
				var gen sql.NullString
				var uncleaned int
				if err := r.db.QueryRowContext(ctx, `SELECT e.stage, e.disk_generation_id,
 (SELECT count(*) FROM portable_export_volumes v WHERE v.export_id=e.id AND (v.cleaned<>1 OR v.generation_id<>e.disk_generation_id))
 FROM portable_exports e WHERE e.id=?`, owner).Scan(&stage, &gen, &uncleaned); err != nil || !gen.Valid || gen.String != id || stage != "ready" || uncleaned != 0 {
					return ErrGenerationRetirement
				}
				exports[owner] = true
			} else {
				if clones[owner] {
					continue
				}
				p, err := r.generationClone(ctx, owner)
				if err != nil || p.Source.ID != id {
					return ErrGenerationRetirement
				}
				retired, err := r.machineRetired(ctx, p.Machine.ID)
				if err != nil || !retired {
					return ErrGenerationRetirement
				}
				clones[owner] = true
			}
		}
	}
	return nil
}
