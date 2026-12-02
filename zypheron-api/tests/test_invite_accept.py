"""Invite accept claims a seat with a conditional update before insert."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import HTTPException

from app.dependencies.entitlement import _firm_owner_cache, _user_cache
from app.dependencies.firm import SupabaseUser
from app.routers.firms import accept_invite


def _future() -> str:
    return (datetime.now(tz=timezone.utc) + timedelta(days=1)).isoformat()


class FakeSupabase:
    def __init__(self, *, force_empty_update: bool = False, conflict_on_insert: bool = False) -> None:
        self.invite = {
            "id": "inv-1",
            "firm_id": "firm-1",
            "role": "member",
            "email": None,
            "max_uses": 1,
            "used_count": 0,
            "expires_at": _future(),
            "revoked_at": None,
        }
        self.members: list[dict] = []
        self.inserts: list[dict] = []
        self.updates: list[dict] = []
        self.force_empty_update = force_empty_update
        self.conflict_on_insert = conflict_on_insert

    async def select(self, table, *, columns="*", filters=None, order=None, limit=None):
        filters = filters or {}
        if table == "firm_invites":
            return [dict(self.invite)]
        if table == "firm_members" and filters.get("role") == "eq.owner":
            return [{"user_id": "owner-1"}]
        if table == "firm_members":
            want_user = filters.get("user_id")
            want_firm = filters.get("firm_id")
            rows = []
            for member in self.members:
                if want_user and want_user != f"eq.{member['user_id']}":
                    continue
                if want_firm and want_firm != f"eq.{member['firm_id']}":
                    continue
                rows.append({"role": member["role"], "user_id": member["user_id"]})
            return rows[: limit or len(rows)]
        if table == "profiles":
            return [{"developer_access": False}]
        return []

    async def update(self, table, patch, *, filters, returning=True):
        self.updates.append({"table": table, "patch": dict(patch), "filters": dict(filters)})
        if self.force_empty_update or table != "firm_invites":
            return []
        if filters.get("id") != f"eq.{self.invite['id']}":
            return []
        if filters.get("revoked_at") == "is.null" and self.invite.get("revoked_at"):
            return []
        if filters.get("used_count") != f"eq.{self.invite['used_count']}":
            return []
        self.invite["used_count"] = patch["used_count"]
        return [dict(self.invite)] if returning else []

    async def insert(self, table, rows, *, returning=True):
        self.inserts.append(dict(rows))
        duplicate = any(
            member["user_id"] == rows["user_id"] and member["firm_id"] == rows["firm_id"]
            for member in self.members
        )
        if self.conflict_on_insert or duplicate:
            if self.conflict_on_insert and not duplicate:
                self.members.append(dict(rows))
            request = httpx.Request("POST", "https://example.test/rest/v1/firm_members")
            response = httpx.Response(409, request=request)
            raise httpx.HTTPStatusError("conflict", request=request, response=response)
        self.members.append(dict(rows))
        return []

    async def rpc(self, fn, params):
        return [{"has_access": True, "features": {"web_dashboard": True}}]


@pytest.fixture(autouse=True)
def _clear_entitlement_caches():
    _user_cache.clear()
    _firm_owner_cache.clear()
    yield
    _user_cache.clear()
    _firm_owner_cache.clear()


@pytest.mark.asyncio
async def test_second_user_cannot_take_a_single_use_invite():
    sb = FakeSupabase()
    first = await accept_invite("raw-token", SupabaseUser(id="user-a", email="a@example.com"), sb)
    assert first.firm_id == "firm-1"
    assert first.role == "member"

    with pytest.raises(HTTPException) as raised:
        await accept_invite("raw-token", SupabaseUser(id="user-b", email="b@example.com"), sb)

    assert raised.value.status_code == 410
    assert len(sb.members) == 1
    assert sb.members[0]["user_id"] == "user-a"
    assert sb.invite["used_count"] == 1


@pytest.mark.asyncio
async def test_same_user_accept_is_idempotent():
    sb = FakeSupabase()
    user = SupabaseUser(id="user-a", email="a@example.com")
    first = await accept_invite("raw-token", user, sb)
    second = await accept_invite("raw-token", user, sb)

    assert second.role == first.role
    assert sb.invite["used_count"] == 1
    assert len(sb.members) == 1
    assert len(sb.inserts) == 1


@pytest.mark.asyncio
async def test_lost_compare_and_swap_does_not_insert():
    sb = FakeSupabase(force_empty_update=True)

    with pytest.raises(HTTPException) as raised:
        await accept_invite("raw-token", SupabaseUser(id="user-a", email=None), sb)

    assert raised.value.status_code == 410
    assert sb.inserts == []
    assert any(call["filters"].get("used_count") == "eq.0" for call in sb.updates)


@pytest.mark.asyncio
async def test_same_user_conflict_keeps_the_claimed_seat():
    sb = FakeSupabase(conflict_on_insert=True)
    accepted = await accept_invite("raw-token", SupabaseUser(id="user-a", email="a@example.com"), sb)

    assert accepted.role == "member"
    assert sb.invite["used_count"] == 1
    assert len(sb.members) == 1
