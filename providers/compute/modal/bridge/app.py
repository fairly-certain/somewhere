"""
Zero-idle-cost Modal FastAPI REST bridge for Forge (`providers/compute/modal`).

Why a thin Modal HTTPS bridge?
- Modal's control plane uses an internal unversioned gRPC (HTTP/2) protocol with
  two-part credentials (`MODAL_TOKEN_ID` + `MODAL_TOKEN_SECRET`).
- Forge provider bundles run with `--unshare-net` and zero secrets, speaking
  HTTP/1.1 REST over `forge-broker` with a single Bearer token.
- Deploying this app into your Modal workspace exposes a private Bearer-protected
  REST gateway (`Authorization: Bearer <MODAL_BRIDGE_TOKEN>`) that scales to zero
  ($0 idle cost) and translates Forge verbs into native `modal.Sandbox` calls,
  including snapshot-backed `stop`/`start` persisted in `modal.Dict`.

Deploy steps:
  1. Generate a random bridge token and store it as a Modal Secret:
       modal secret create forge-modal-bridge MODAL_BRIDGE_TOKEN="$(openssl rand -hex 32)"
     (and save the same token as `MODAL_BRIDGE_TOKEN` in `~/.config/somewhere/secrets.env`)
  2. Deploy the bridge:
       modal deploy providers/compute/modal/bridge/app.py
  3. Configure the printed `https://<workspace>--forge-modal-bridge-api.modal.run`
     URL in `~/.config/somewhere/config.toml`:
       [destinations.modal]
       base = "https://<workspace>--forge-modal-bridge-api.modal.run"
"""

import base64
import hmac
import os
import time
import uuid
from typing import Any, Optional

import modal

BRIDGE_VERSION = 2
PROTOCOL_VERSION = 1

app = modal.App("forge-modal-bridge")
bridge_image = modal.Image.debian_slim(python_version="3.12").pip_install("fastapi[standard]")
state_dict = modal.Dict.from_name("forge-modal-bridge-state", create_if_missing=True)
ops_dict = modal.Dict.from_name("forge-modal-bridge-ops", create_if_missing=True)


def _check_auth(authorization: str | None) -> bool:
    expected = os.environ.get("MODAL_BRIDGE_TOKEN", "")
    if not expected or not authorization or not authorization.startswith("Bearer "):
        return False
    token = authorization[len("Bearer ") :]
    return hmac.compare_digest(token, expected)


def _sandbox_app() -> modal.App:
    return modal.App.lookup("forge-modal-sandboxes", create_if_missing=True)


def _resolve_image(image_name: str | None, snapshot_id: str | None) -> modal.Image:
    if snapshot_id:
        return modal.Image.from_id(snapshot_id)
    if image_name and image_name.startswith("im-"):
        return modal.Image.from_id(image_name)
    if image_name and image_name != "debian-slim":
        return modal.Image.from_registry(image_name)
    return modal.Image.debian_slim(python_version="3.12")


@app.function(
    image=bridge_image,
    secrets=[modal.Secret.from_name("forge-modal-bridge")],
    scaledown_window=60,
)
@modal.asgi_app()
def api():
    from fastapi import FastAPI, Header, HTTPException, Request
    from fastapi.responses import JSONResponse

    web = FastAPI(title="Forge Modal Bridge", version="0.1.0")

    def require_auth(authorization: str | None):
        if not _check_auth(authorization):
            raise HTTPException(status_code=401, detail="unauthorized")

    def load_record(rec_id: str) -> dict[str, Any] | None:
        return state_dict.get(f"sb:{rec_id}")

    def save_record(rec: dict[str, Any]) -> None:
        state_dict[f"sb:{rec['id']}"] = rec

    def delete_record(rec_id: str) -> None:
        try:
            del state_dict[f"sb:{rec_id}"]
        except KeyError:
            pass

    def all_records(instance: str | None = None) -> list[dict[str, Any]]:
        out = []
        for k, v in state_dict.items():
            if not str(k).startswith("sb:") or not isinstance(v, dict):
                continue
            if instance and v.get("labels", {}).get("sw.instance") != instance:
                continue
            out.append(v)
        return out

    @web.get("/v1/health")
    def health(authorization: str | None = Header(default=None)):
        require_auth(authorization)
        return {
            "ok": True,
            "sandboxes": len(all_records()),
            "bridge_version": BRIDGE_VERSION,
            "protocol_version": PROTOCOL_VERSION,
        }

    @web.get("/v1/operations/{key}")
    def get_op(key: str, authorization: str | None = Header(default=None)):
        require_auth(authorization)
        op = ops_dict.get(key)
        if not op:
            rev = state_dict.get("meta:revision") or 1
            return JSONResponse(status_code=404, content={"revision": rev})
        return op

    def next_rev() -> int:
        rev = int(state_dict.get("meta:revision") or 1) + 1
        state_dict["meta:revision"] = rev
        return rev

    @web.get("/v1/sandboxes")
    def list_sandboxes(instance: str | None = None, authorization: str | None = Header(default=None)):
        require_auth(authorization)
        recs = all_records(instance)
        # Reconcile live Modal state for running records.
        for rec in recs:
            if rec.get("state") == "running" and rec.get("modal_id"):
                try:
                    sb = modal.Sandbox.from_id(rec["modal_id"])
                    if sb.poll() is not None:
                        rec["state"] = "stopped"
                        save_record(rec)
                except Exception:
                    pass
        return {"sandboxes": recs, "revision": int(state_dict.get("meta:revision") or 1)}

    @web.post("/v1/sandboxes")
    async def create_sandbox(
        request: Request,
        authorization: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ):
        require_auth(authorization)
        if idempotency_key and ops_dict.get(idempotency_key):
            prev = ops_dict[idempotency_key]
            return JSONResponse(status_code=prev["status"], content=prev["response"], headers={"Idempotent-Replayed": "true"})

        body = await request.json()
        name = str(body.get("name") or f"modal-{uuid.uuid4().hex[:8]}")
        labels = dict(body.get("labels") or {})
        inst = labels.get("sw.instance")
        for existing in all_records(inst):
            if existing.get("name") == name:
                raise HTTPException(status_code=409, detail=f"{name} already exists")

        cpu = float(body.get("cpu") or 1.0)
        memory_mib = int(body.get("memory_mib") or 1024)
        timeout_s = int(body.get("timeout_seconds") or 300)
        ports = [int(p) for p in (body.get("encrypted_ports") or [])]
        gpu = body.get("gpu")
        region = body.get("region")
        img = _resolve_image(body.get("image"), body.get("from_snapshot_id"))

        sb = modal.Sandbox.create(
            app=_sandbox_app(),
            image=img,
            cpu=cpu,
            memory=memory_mib,
            timeout=timeout_s,
            encrypted_ports=ports or None,
            gpu=gpu or None,
            region=region or None,
        )
        tunnels_map: dict[str, str] = {}
        tunnel_error: str | None = None
        if ports:
            try:
                tuns = sb.tunnels(timeout=10)
                for p, t in tuns.items():
                    tunnels_map[str(p)] = t.url
            except Exception as exc:
                tunnel_error = f"failed to inspect Modal tunnels: {exc}"

        rev = next_rev()
        rec = {
            "id": sb.object_id,
            "modal_id": sb.object_id,
            "name": name,
            "state": "running",
            "cpu": cpu,
            "memory_mib": memory_mib,
            "timeout_seconds": timeout_s,
            "image": body.get("image") or "debian-slim",
            "encrypted_ports": ports,
            "gpu": gpu,
            "region": region,
            "generation": rev,
            "labels": labels,
            "snapshot_image_id": body.get("from_snapshot_id"),
            "tunnels": tunnels_map,
            "tunnel_error": tunnel_error,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        save_record(rec)
        if idempotency_key:
            ops_dict[idempotency_key] = {"key": idempotency_key, "method": "POST", "path": "/v1/sandboxes", "status": 201, "response": rec}
        return JSONResponse(status_code=201, content=rec)

    @web.post("/v1/sandboxes/{rec_id}/stop")
    def stop_sandbox(
        rec_id: str,
        authorization: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ):
        require_auth(authorization)
        if idempotency_key and ops_dict.get(idempotency_key):
            prev = ops_dict[idempotency_key]
            return JSONResponse(status_code=prev["status"], content=prev["response"], headers={"Idempotent-Replayed": "true"})
        rec = load_record(rec_id)
        if not rec:
            raise HTTPException(status_code=404, detail="sandbox not found")
        changed = rec.get("state") != "stopped"
        if changed and rec.get("modal_id"):
            try:
                sb = modal.Sandbox.from_id(rec["modal_id"])
                snap = sb.snapshot_filesystem()
            except Exception as exc:
                raise HTTPException(
                    status_code=500,
                    detail=f"snapshot_filesystem failed before stop; sandbox left running to prevent data loss: {exc}",
                )
            rec["snapshot_image_id"] = snap.object_id
            save_record(rec)
            try:
                sb.terminate()
            except Exception as exc:
                raise HTTPException(
                    status_code=500,
                    detail=f"terminate failed after filesystem snapshot {snap.object_id}: {exc}",
                )
            rec["state"] = "stopped"
            rec["tunnels"] = {}
            rec["tunnel_error"] = None
            rec["generation"] = next_rev()
            save_record(rec)
        resp = {"sandbox": rec, "changed": changed}
        if idempotency_key:
            ops_dict[idempotency_key] = {"key": idempotency_key, "method": "POST", "path": f"/v1/sandboxes/{rec_id}/stop", "status": 200, "response": resp}
        return resp

    @web.post("/v1/sandboxes/{rec_id}/start")
    async def start_sandbox(
        rec_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ):
        require_auth(authorization)
        if idempotency_key and ops_dict.get(idempotency_key):
            prev = ops_dict[idempotency_key]
            return JSONResponse(status_code=prev["status"], content=prev["response"], headers={"Idempotent-Replayed": "true"})
        rec = load_record(rec_id)
        if not rec:
            raise HTTPException(status_code=404, detail="sandbox not found")
        try:
            body = await request.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            body = {}
        changed = rec.get("state") != "running"
        if changed:
            snap_id = rec.get("snapshot_image_id")
            if not snap_id and rec.get("modal_id"):
                raise HTTPException(
                    status_code=500,
                    detail="stopped sandbox has no persisted filesystem snapshot; refusing to recreate fresh base image",
                )
            ports = [int(p) for p in (body.get("encrypted_ports") or rec.get("encrypted_ports") or [])]
            timeout_s = int(body.get("timeout_seconds") or rec.get("timeout_seconds") or 300)
            img = _resolve_image(rec.get("image"), snap_id)
            sb = modal.Sandbox.create(
                app=_sandbox_app(),
                image=img,
                cpu=float(rec.get("cpu") or 1.0),
                memory=int(rec.get("memory_mib") or 1024),
                timeout=timeout_s,
                encrypted_ports=ports or None,
                gpu=rec.get("gpu") or None,
                region=rec.get("region") or None,
            )
            tunnels_map: dict[str, str] = {}
            tunnel_error: str | None = None
            if ports:
                try:
                    tuns = sb.tunnels(timeout=10)
                    for p, t in tuns.items():
                        tunnels_map[str(p)] = t.url
                except Exception as exc:
                    tunnel_error = f"failed to restore Modal tunnels on start: {exc}"
            rec["modal_id"] = sb.object_id
            rec["encrypted_ports"] = ports
            rec["timeout_seconds"] = timeout_s
            rec["tunnels"] = tunnels_map
            rec["tunnel_error"] = tunnel_error
            rec["state"] = "running"
            rec["generation"] = next_rev()
            save_record(rec)
        resp = {"sandbox": rec, "changed": changed}
        if idempotency_key:
            ops_dict[idempotency_key] = {"key": idempotency_key, "method": "POST", "path": f"/v1/sandboxes/{rec_id}/start", "status": 200, "response": resp}
        return resp

    @web.delete("/v1/sandboxes/{rec_id}")
    def delete_sandbox(
        rec_id: str,
        authorization: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ):
        require_auth(authorization)
        if idempotency_key and ops_dict.get(idempotency_key):
            prev = ops_dict[idempotency_key]
            return JSONResponse(status_code=prev["status"], content=prev["response"], headers={"Idempotent-Replayed": "true"})
        rec = load_record(rec_id)
        if not rec:
            raise HTTPException(status_code=404, detail="sandbox not found")
        if rec.get("state") == "running" and rec.get("modal_id"):
            try:
                modal.Sandbox.from_id(rec["modal_id"]).terminate()
            except Exception:
                pass
        delete_record(rec_id)
        next_rev()
        if idempotency_key:
            ops_dict[idempotency_key] = {"key": idempotency_key, "method": "DELETE", "path": f"/v1/sandboxes/{rec_id}", "status": 200, "response": rec}
        return rec

    @web.post("/v1/sandboxes/{rec_id}/exec")
    async def exec_sandbox(rec_id: str, request: Request, authorization: str | None = Header(default=None)):
        require_auth(authorization)
        rec = load_record(rec_id)
        if not rec or rec.get("state") != "running":
            raise HTTPException(status_code=409, detail="sandbox is not running")
        body = await request.json()
        argv = body.get("argv") or ["sh", "-c", "true"]
        stdin_b64 = body.get("stdin_b64")
        sb = modal.Sandbox.from_id(rec["modal_id"])
        p = sb.exec(*[str(a) for a in argv], text=False)
        if stdin_b64:
            p.stdin.write(base64.b64decode(stdin_b64))
            p.stdin.write_eof()
            p.stdin.drain()
        out = p.stdout.read()
        err = p.stderr.read()
        rc = p.wait()
        if not isinstance(rc, int) or isinstance(rc, bool):
            raise HTTPException(
                status_code=502,
                detail=f"modal exec did not return an integer exit code (got {rc!r})",
            )
        return {
            "exitCode": rc,
            "stdout_b64": base64.b64encode(out).decode(),
            "stderr_b64": base64.b64encode(err).decode(),
        }

    @web.post("/v1/sandboxes/{rec_id}/snapshot")
    def snapshot_sandbox(
        rec_id: str,
        authorization: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ):
        require_auth(authorization)
        if idempotency_key and ops_dict.get(idempotency_key):
            prev = ops_dict[idempotency_key]
            return JSONResponse(status_code=prev["status"], content=prev["response"], headers={"Idempotent-Replayed": "true"})
        rec = load_record(rec_id)
        if not rec:
            raise HTTPException(status_code=404, detail="sandbox not found")
        snap_id = rec.get("snapshot_image_id")
        if not snap_id and rec.get("modal_id"):
            sb = modal.Sandbox.from_id(rec["modal_id"])
            snap_id = sb.snapshot_filesystem().object_id
            rec["snapshot_image_id"] = snap_id
            save_record(rec)
        if not snap_id:
            snap_id = f"im-empty-{uuid.uuid4().hex[:12]}"
        state_dict[f"snap:{snap_id}"] = {"id": snap_id, "source_id": rec_id, "instance": rec.get("labels", {}).get("sw.instance")}
        resp = {"snapshot_id": snap_id, "sandbox": rec}
        if idempotency_key:
            ops_dict[idempotency_key] = {"key": idempotency_key, "method": "POST", "path": f"/v1/sandboxes/{rec_id}/snapshot", "status": 201, "response": resp}
        return JSONResponse(status_code=201, content=resp)

    @web.delete("/v1/snapshots/{snap_id}")
    def delete_snapshot(
        snap_id: str,
        authorization: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ):
        require_auth(authorization)
        key = f"snap:{snap_id}"
        if not state_dict.get(key):
            raise HTTPException(status_code=404, detail="snapshot not found")
        del state_dict[key]
        resp = {"snapshot_id": snap_id, "deleted": True}
        if idempotency_key:
            ops_dict[idempotency_key] = {"key": idempotency_key, "method": "DELETE", "path": f"/v1/snapshots/{snap_id}", "status": 200, "response": resp}
        return resp

    return web
