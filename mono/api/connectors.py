"""API 中心：连接器配置、密钥托管与连通性检测。"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..catalog import CATALOG_BY_KEY, CATEGORY_LABELS
from ..connectors import connector_rows, run_connector_test
from ..db import audit, db, now_iso
from ..security import decrypt_secret, encrypt_secret
from .deps import get_current_user

router = APIRouter(prefix="/api/connectors", tags=["connectors"])


def mask_secret(secret: str) -> str:
    """把托管的密钥改写成可辨认但不可用的样子：sk-abc…9f2c。

    要求是「配完能看见自己的 Key 长什么样」，不是把 Key 再交出去一遍，
    所以只留头尾各几位，中间一律打星；太短的值干脆只留后四位。
    """
    text = (secret or "").strip()
    if not text:
        return ""
    if len(text) <= 8:
        return "****" + text[-2:]
    if len(text) <= 16:
        return text[:3] + "*" * 6 + text[-2:]
    return text[:6] + "…" + text[-4:]


class ConnectorIn(BaseModel):
    enabled: bool | None = None
    base_url: str | None = None
    config: dict[str, Any] | None = None
    secret: str | None = None


def present(row: dict[str, Any]) -> dict[str, Any]:
    # kind 是目录里的类型，key 是这一条配置自己的名字（deepseek / deepseek-2）
    kind = str(row.get("kind") or row["key"])
    meta = CATALOG_BY_KEY.get(kind, {})
    try:
        config = json.loads(row.get("config_json") or "{}")
    except json.JSONDecodeError:
        config = {}
    encrypted = row.get("secret_enc") or ""
    masked = mask_secret(decrypt_secret(encrypted)) if encrypted else ""
    base_url = str(row.get("base_url") or "").strip()
    # 自定义模型允许自己起名：配置页与对话页的模型下拉都优先显示这个名字
    label = str(config.get("label") or "").strip()
    return {
        "key": row["key"],
        "kind": kind,
        "kind_name": meta.get("name", row["name"]),
        "name": label or row["name"],
        "vendor": row.get("vendor", ""),
        "category": row["category"],
        "category_label": CATEGORY_LABELS.get(row["category"], row["category"]),
        "description": row.get("description", ""),
        "auth_type": row.get("auth_type", ""),
        "base_url": row.get("base_url", ""),
        "enabled": bool(row.get("enabled")),
        # 「已配置」= 真的能用：有托管密钥、是本地 CLI，或者上次检测确实出了结果。
        # 自定义模型/内网网关可以不带 Key，只认最后一条——否则检测成功了也不进「已接入」列表。
        "configured": bool(encrypted) or row.get("auth_type") == "cli" or bool(row.get("last_check_ok")),
        # 「已接入」列表按这个收：保存过但还没检测的自定义模型也要看得见，
        # 否则用户刚填完就看到「尚未配置大模型」，会以为没存上。
        # 只对 custom 放宽——其它内置连接器目录里本来就带着默认地址与模型名，
        # 放宽的话没配过的 DeepSeek / Claude 会一起冒出来，列表立刻变成一锅粥。
        "saved": bool(encrypted)
        or row.get("auth_type") == "cli"
        or bool(row.get("last_check_ok"))
        # 手工添加过的条目：免密钥的本地网关也要留在列表里，否则加完就看不见了
        or bool(config.get("added"))
        or (
            kind == "custom"
            and bool(base_url)
            and bool(str(config.get("model") or "").strip())
        ),
        "secret_masked": masked,
        "config": config,
        "fields": meta.get("fields", []),
        "secret_label": meta.get("secret_label", "API Key"),
        "secret_required": meta.get("secret_required", False),
        "docs_url": row.get("docs_url", ""),
        "last_check_at": row.get("last_check_at"),
        "last_check_ok": row.get("last_check_ok"),
        "last_check_msg": row.get("last_check_msg"),
    }


@router.get("")
async def list_connectors():
    return [present(row) for row in connector_rows()]


class ConnectorAdd(BaseModel):
    kind: str
    name: str = ""
    base_url: str | None = None
    config: dict[str, Any] | None = None
    secret: str | None = None


def _blank_slot(row: dict[str, Any], meta: dict[str, Any]) -> bool:
    """这一条还是目录里那条空壳吗：没密钥、没检测过、填的都还是默认值。

    是空壳就直接用掉，不多插一条空行；配置过的绝不覆盖——旧的只有点删除才消失。
    """
    if row.get("secret_enc") or row.get("last_check_ok"):
        return False
    if str(row.get("key") or "") != str(meta.get("key") or ""):
        return False
    base = str(row.get("base_url") or "").strip().rstrip("/")
    default_base = str(meta.get("base_url") or "").strip().rstrip("/")
    if base and base != default_base:
        return False
    try:
        config = json.loads(row.get("config_json") or "{}")
    except json.JSONDecodeError:
        config = {}
    if str(config.get("label") or "").strip() or config.get("added"):
        return False
    for field in meta.get("fields", []):
        want = str(field.get("default") or "")
        if str(config.get(field["key"]) or "") != want:
            return False
    return True


def _next_key(conn, kind: str) -> str:
    """同一类型的下一条：deepseek-2、deepseek-3……"""
    taken = {row["key"] for row in conn.execute("SELECT key FROM connectors").fetchall()}
    n = 2
    while f"{kind}-{n}" in taken:
        n += 1
    return f"{kind}-{n}"


@router.post("")
async def add_connector(payload: ConnectorAdd, user=Depends(get_current_user)):
    """添加一条 API 配置：同一类型可以有多条，互不覆盖，旧的只有点删除才消失。"""
    kind = (payload.kind or "").strip()
    meta = CATALOG_BY_KEY.get(kind)
    if not meta:
        raise HTTPException(status_code=404, detail="没有这种连接器类型")
    secret = (payload.secret or "").strip()
    base_url = (payload.base_url or "").strip().rstrip("/")
    if base_url and not base_url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Base URL 必须以 http:// 或 https:// 开头")
    config = dict(payload.config or {})
    model = str(config.get("model") or "").strip()
    if kind == "custom" and (not base_url or not model):
        raise HTTPException(status_code=400, detail="自定义模型要填 Base URL 与模型名称")
    if meta.get("secret_required") and not secret:
        raise HTTPException(status_code=400, detail=f"{meta['name']} 需要填 API Key")
    if not base_url:
        base_url = str(meta.get("base_url") or "")

    ts = now_iso()
    with db() as conn:
        rows = [dict(row) for row in conn.execute(
            "SELECT * FROM connectors WHERE kind=? ORDER BY id", (kind,)
        ).fetchall()]
        slot = next((row for row in rows if _blank_slot(row, meta)), None)
        wanted = (payload.name or "").strip()
        if wanted:
            name = wanted
            existing = {row["name"] for row in conn.execute("SELECT name FROM connectors").fetchall()}
            n = 2
            while name in existing:
                name = f"{wanted} #{n}"
                n += 1
        else:
            name = str(meta["name"])
            # 第二条起自动带序号：下拉里同名也能分清是哪一条
            if rows and not slot:
                name = f"{name} #{len(rows) + 1}"

        merged = {field["key"]: field.get("default", "") for field in meta.get("fields", [])}
        merged.update({k: v for k, v in config.items() if v not in ("", None)})
        merged["added"] = True
        merged["label"] = wanted
        encrypted = encrypt_secret(secret) if secret else ""
        if slot:
            key = slot["key"]
            conn.execute(
                "UPDATE connectors SET name=?, base_url=?, enabled=1, config_json=?, secret_enc=?,"
                " last_check_at=NULL, last_check_ok=NULL, last_check_msg=NULL, updated_at=?"
                " WHERE key=?",
                (name, base_url, json.dumps(merged, ensure_ascii=False), encrypted, ts, key),
            )
        else:
            key = _next_key(conn, kind)
            conn.execute(
                """INSERT INTO connectors
                   (key, kind, name, vendor, category, description, auth_type, base_url,
                    enabled, config_json, secret_enc, docs_url, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    key,
                    kind,
                    name,
                    meta.get("vendor", ""),
                    meta["category"],
                    meta.get("description", ""),
                    meta["auth_type"],
                    base_url,
                    1,
                    json.dumps(merged, ensure_ascii=False),
                    encrypted,
                    meta.get("docs_url", ""),
                    ts,
                    ts,
                ),
            )
        row = conn.execute("SELECT * FROM connectors WHERE key=?", (key,)).fetchone()
    audit(user.get("u", ""), "connector_add", f"添加 API {name}（{kind}）")
    return present(dict(row))


@router.put("/{key}")
async def update_connector(key: str, payload: ConnectorIn, user=Depends(get_current_user)):
    with db() as conn:
        row = conn.execute("SELECT * FROM connectors WHERE key=?", (key,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="连接器不存在")
        fields: dict[str, Any] = {}
        if payload.enabled is not None:
            fields["enabled"] = 1 if payload.enabled else 0
        if payload.base_url is not None:
            base_url = payload.base_url.strip().rstrip("/")
            if base_url and not base_url.startswith(("http://", "https://")):
                raise HTTPException(status_code=400, detail="Base URL 必须以 http:// 或 https:// 开头")
            fields["base_url"] = base_url
        if payload.config is not None:
            # 合并而不是整段替换：added / label 这些标记不能被一次改配置冲掉
            try:
                current = json.loads(row["config_json"] or "{}")
            except json.JSONDecodeError:
                current = {}
            merged = {**current, **payload.config}
            fields["config_json"] = json.dumps(merged, ensure_ascii=False)
        if payload.secret is not None and payload.secret.strip():
            # 空字符串表示「不改动已托管的 Key」，别让一次误保存把 Key 清掉
            fields["secret_enc"] = encrypt_secret(payload.secret.strip())
        fields["updated_at"] = now_iso()
        columns = ", ".join(f"{k}=?" for k in fields)
        conn.execute(f"UPDATE connectors SET {columns} WHERE key=?", (*fields.values(), key))
    audit(user.get("u", ""), "connector_update", f"更新连接器 {key}")
    return {
        "ok": True,
        "secret_masked": mask_secret(payload.secret.strip()) if payload.secret and payload.secret.strip() else "",
    }


@router.delete("/{key}")
async def remove_connector(key: str, user=Depends(get_current_user)):
    """删除一条 API 配置：多条里的那一条连行带密钥一起删掉。

    目录里的第一条（key == kind）留着当空壳，只清密钥、停用、清检测结果，
    用户随时能重新加回来；界面上两种情况都是「这一条消失了」。
    """
    with db() as conn:
        row = conn.execute("SELECT * FROM connectors WHERE key=?", (key,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="连接器不存在")
        kind = str(row["kind"] or row["key"])
        if key != kind:
            conn.execute("DELETE FROM connectors WHERE key=?", (key,))
        else:
            # 目录里那一条退回空壳：名字、地址、模型都回默认值，下次添加可以直接用它
            meta = CATALOG_BY_KEY.get(kind, {})
            defaults = {field["key"]: field.get("default", "") for field in meta.get("fields", [])}
            conn.execute(
                "UPDATE connectors SET name=?, base_url=?, config_json=?, secret_enc='', enabled=0,"
                " last_check_at=NULL, last_check_ok=NULL, last_check_msg='已删除这条配置，可重新添加',"
                " updated_at=? WHERE key=?",
                (
                    meta.get("name", row["name"]),
                    meta.get("base_url", ""),
                    json.dumps(defaults, ensure_ascii=False),
                    now_iso(),
                    key,
                ),
            )
    audit(user.get("u", ""), "connector_remove", f"删除连接器配置 {key}")
    return {"ok": True}


@router.post("/{key}/test")
async def test_connector(key: str, user=Depends(get_current_user)):
    with db() as conn:
        exists = conn.execute("SELECT key FROM connectors WHERE key=?", (key,)).fetchone()
    if not exists:
        raise HTTPException(status_code=404, detail="连接器不存在")
    result = await run_connector_test(key)
    audit(user.get("u", ""), "connector_test", f"检测连接器 {key}：{result.message[:120]}")
    return {"ok": result.ok, "message": result.message, "data": result.data}
