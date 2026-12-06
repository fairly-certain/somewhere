import { describe, expect, test } from "bun:test";
import { buildGuestRunCommand, isAllowedUnderHome, Refusal, resolveGuestWorkdir } from "../src/index.ts";

describe("under_home working directories", () => {
  test("accepts exactly the paths swd's GuestPath accepts", () => {
    for (const good of ["app", "work/tools/app", "stack/services/api", "a.b/c-d_e", ".hidden/x"]) {
      expect(isAllowedUnderHome(good)).toBe(true);
    }
    // The rejects of `core/compute/src/run.rs` `GuestPath::new`, plus shell and home escapes.
    for (const bad of ["", "/etc", "a/../b", "..", "a//b", "a/", "has space", "a/./b", "$(x)", "~/x", "a\0b", "x".repeat(257)]) {
      expect(isAllowedUnderHome(bad)).toBe(false);
    }
  });

  test("resolves home and under_home to an absolute guest path", () => {
    expect(resolveGuestWorkdir("home", "/root")).toBe("/root");
    expect(resolveGuestWorkdir({ under_home: "work/app" }, "/root")).toBe("/root/work/app");
    expect(resolveGuestWorkdir({ under_home: "work" }, "/workspace/")).toBe("/workspace/work");
    expect(resolveGuestWorkdir({ under_home: "work" }, "/")).toBe("/work");
  });

  test("refuses an escaping under_home with the action and resource", () => {
    let caught: unknown;
    try {
      resolveGuestWorkdir({ under_home: "../etc" }, "/root", { action: "exec", resource: "m1" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Refusal);
    expect(caught).toMatchObject({ reason: "SW_PROVIDER_ACTION_UNSUPPORTED", action: "exec", resource: "m1" });
  });
});

describe("buildGuestRunCommand", () => {
  const base = { machine: "m1", argv: ["echo", "it's"] };
  test("cds into the home or under_home directory and quotes argv and env", () => {
    expect(buildGuestRunCommand({ ...base, dir: "home" })).toBe(`cd "\${HOME:-.}" && 'echo' 'it'\\''s'`);
    expect(buildGuestRunCommand({ ...base, dir: { under_home: "work/app" }, env: { A: "1 2" } })).toBe(
      `cd "\${HOME:-.}/work/app" && env A='1 2' 'echo' 'it'\\''s'`,
    );
    expect(buildGuestRunCommand({ ...base, dir: "home" }, { home: "$HOME", cdHome: false })).toBe(`'echo' 'it'\\''s'`);
    expect(buildGuestRunCommand({ ...base, dir: { under_home: "w" } }, { home: "${HOME:-/data/home}" })).toStartWith(
      'cd "${HOME:-/data/home}/w" && ',
    );
  });

  test("refuses an escaping under_home before building anything", () => {
    expect(() => buildGuestRunCommand({ ...base, dir: { under_home: "../x" } })).toThrow(Refusal);
    expect(() => buildGuestRunCommand({ ...base, dir: { under_home: '$(rm -rf ~)' } })).toThrow(Refusal);
  });
});
