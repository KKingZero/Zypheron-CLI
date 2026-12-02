"""Tests for authentication endpoints (registration, login, logout).

Tests cover:
- User registration
- Email/password login
- Session management
- Logout
- Current user retrieval
- Authentication middleware
"""

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.license import License
from app.models.session import Session
from app.routers.auth import hash_token
from app.models.user import User


_REGISTER_ACK = {
    "status": "accepted",
    "message": "If this address is available, the account is ready. Continue to login.",
}


class TestUserRegistration:
    """Tests for POST /auth/register endpoint."""

    async def test_register_success(
        self,
        client: AsyncClient,
        test_db: AsyncSession,
    ):
        """Registration acknowledges without returning a session token."""
        response = await client.post(
            "/auth/register",
            json={
                "email": "newuser@example.com",
                "password": "SecurePass123!",
            },
        )

        assert response.status_code == 200
        assert response.json() == _REGISTER_ACK
        assert "access_token" not in response.json()

        user = (await test_db.execute(
            select(User).where(User.email == "newuser@example.com")
        )).scalar_one_or_none()
        assert user is not None
        assert user.tier == "free"

        login = await client.post(
            "/auth/login",
            json={"email": "newuser@example.com", "password": "SecurePass123!"},
        )
        assert login.status_code == 200
        assert login.json()["access_token"]
        assert login.json()["expires_in"]

    async def test_register_creates_free_license(
        self,
        client: AsyncClient,
        test_db: AsyncSession,
    ):
        """Test that registration creates default free license."""
        response = await client.post(
            "/auth/register",
            json={
                "email": "licensed@example.com",
                "password": "SecurePass123!",
            },
        )

        assert response.status_code == 200
        assert response.json() == _REGISTER_ACK

        user = (await test_db.execute(
            select(User).where(User.email == "licensed@example.com")
        )).scalar_one()
        license = (await test_db.execute(
            select(License).where(License.user_id == user.id)
        )).scalar_one_or_none()

        assert license is not None
        assert license.tier == "free"
        assert license.status == "active"

    async def test_register_creates_session(
        self,
        client: AsyncClient,
        test_db: AsyncSession,
    ):
        """Registration does not open a session. Login does, with an expiry."""
        response = await client.post(
            "/auth/register",
            json={
                "email": "session@example.com",
                "password": "SecurePass123!",
            },
        )

        assert response.status_code == 200
        user = (await test_db.execute(
            select(User).where(User.email == "session@example.com")
        )).scalar_one()
        sessions = (await test_db.execute(
            select(Session).where(Session.user_id == user.id)
        )).scalars().all()
        assert sessions == []

        login = await client.post(
            "/auth/login",
            json={"email": "session@example.com", "password": "SecurePass123!"},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
        session = (await test_db.execute(
            select(Session).where(
                Session.user_id == user.id,
                Session.token == hash_token(token),
            )
        )).scalar_one_or_none()
        assert session is not None
        assert session.is_active is True
        assert session.expires_at is not None

    async def test_register_duplicate_email(
        self,
        client: AsyncClient,
        test_user: User,
    ):
        """An existing email gets the same acknowledgement and keeps its password."""
        response = await client.post(
            "/auth/register",
            json={
                "email": test_user.email,
                "password": "AnotherPass456!",
            },
        )

        assert response.status_code == 200
        assert response.json() == _REGISTER_ACK

        original = await client.post(
            "/auth/login",
            json={"email": test_user.email, "password": "testpass123"},
        )
        assert original.status_code == 200
        replaced = await client.post(
            "/auth/login",
            json={"email": test_user.email, "password": "AnotherPass456!"},
        )
        assert replaced.status_code == 401
        assert replaced.json()["detail"] == "Invalid credentials"

    async def test_register_invalid_email(
        self,
        client: AsyncClient,
    ):
        """Test registration with invalid email format."""
        response = await client.post(
            "/auth/register",
            json={
                "email": "not-an-email",
                "password": "SecurePass123!",
            },
        )

        # Should fail validation
        assert response.status_code == 422


class TestUserLogin:
    """Tests for POST /auth/login endpoint."""

    async def test_login_success(
        self,
        client: AsyncClient,
        test_user: User,
        test_db: AsyncSession,
    ):
        """Test successful login with correct credentials."""
        response = await client.post(
            "/auth/login",
            json={
                "email": test_user.email,
                "password": "testpass123",  # Password from fixture
            },
        )

        assert response.status_code == 200
        data = response.json()

        # Verify response structure
        assert "user" in data
        assert "access_token" in data
        assert "token_type" in data

        # Verify user data
        assert data["user"]["email"] == test_user.email
        assert data["user"]["id"] == test_user.id

        # Verify token provided
        assert data["access_token"] is not None

        # Verify last_login updated
        await test_db.refresh(test_user)
        assert test_user.last_login is not None

    async def test_login_wrong_password(
        self,
        client: AsyncClient,
        test_user: User,
    ):
        """Test login with incorrect password fails."""
        response = await client.post(
            "/auth/login",
            json={
                "email": test_user.email,
                "password": "wrongpassword",
            },
        )

        assert response.status_code == 401
        data = response.json()
        assert "invalid" in data["detail"].lower()

    async def test_login_nonexistent_user(
        self,
        client: AsyncClient,
    ):
        """Test login with non-existent email fails."""
        response = await client.post(
            "/auth/login",
            json={
                "email": "nonexistent@example.com",
                "password": "anypassword",
            },
        )

        assert response.status_code == 401
        data = response.json()
        assert "invalid" in data["detail"].lower()

    async def test_login_inactive_user(
        self,
        client: AsyncClient,
        test_user: User,
        test_db: AsyncSession,
    ):
        """Test login with inactive user account fails."""
        # Deactivate user
        test_user.is_active = False
        await test_db.commit()

        response = await client.post(
            "/auth/login",
            json={
                "email": test_user.email,
                "password": "testpass123",
            },
        )

        assert response.status_code == 401


class TestUserLogout:
    """Tests for POST /auth/logout endpoint."""

    async def test_logout_success(
        self,
        client: AsyncClient,
        auth_headers: dict[str, str],
        test_user: User,
        test_db: AsyncSession,
    ):
        """Test successful logout invalidates session."""
        response = await client.post(
            "/auth/logout",
            headers=auth_headers,
        )

        assert response.status_code == 204

        # Verify session invalidated
        token = auth_headers["Authorization"].replace("Bearer ", "")
        stmt = select(Session).where(
            Session.token == hash_token(token),
            Session.user_id == test_user.id,
        )
        result = await test_db.execute(stmt)
        session = result.scalar_one_or_none()

        assert session is not None
        assert session.is_active is False

    async def test_logout_without_auth(
        self,
        client: AsyncClient,
    ):
        """Test logout without authentication fails."""
        response = await client.post("/auth/logout")

        assert response.status_code == 401


class TestCurrentUser:
    """Tests for GET /auth/me endpoint."""

    async def test_get_current_user_success(
        self,
        client: AsyncClient,
        auth_headers: dict[str, str],
        test_user: User,
    ):
        """Test retrieving current authenticated user."""
        response = await client.get(
            "/auth/me",
            headers=auth_headers,
        )

        assert response.status_code == 200
        data = response.json()

        assert data["id"] == test_user.id
        assert data["email"] == test_user.email
        assert data["tier"] == test_user.tier

    async def test_get_current_user_without_auth(
        self,
        client: AsyncClient,
    ):
        """Test retrieving current user without authentication fails."""
        response = await client.get("/auth/me")

        assert response.status_code == 401


class TestAuthenticationMiddleware:
    """Tests for JWT authentication and middleware."""

    async def test_invalid_token_format(
        self,
        client: AsyncClient,
    ):
        """Test request with invalid token format."""
        response = await client.get(
            "/auth/me",
            headers={"Authorization": "InvalidFormat token123"},
        )

        assert response.status_code == 401

    async def test_missing_bearer_prefix(
        self,
        client: AsyncClient,
    ):
        """Test request with missing Bearer prefix."""
        response = await client.get(
            "/auth/me",
            headers={"Authorization": "sometoken123"},
        )

        assert response.status_code == 401

    async def test_expired_session(
        self,
        client: AsyncClient,
        test_user: User,
        test_db: AsyncSession,
    ):
        """Test request with expired/invalidated session."""
        from app.core.security import create_access_token

        # Create token but don't create session (simulates expired)
        token = create_access_token({
            "sub": str(test_user.id),
            "email": test_user.email,
        })

        response = await client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )

        assert response.status_code == 401
        data = response.json()
        assert "invalid" in data["detail"].lower() or "expired" in data["detail"].lower()

    async def test_expired_jwt_rejected_with_live_session(
        self,
        client: AsyncClient,
        test_user: User,
        test_db: AsyncSession,
    ):
        """An active session row does not keep an expired JWT alive."""
        from datetime import datetime, timedelta, timezone

        from jose import jwt

        from app.core.config import get_settings

        settings = get_settings()
        token = jwt.encode(
            {
                "sub": str(test_user.id),
                "email": test_user.email,
                "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
            },
            settings.jwt_secret_key,
            algorithm=settings.jwt_algorithm,
        )
        test_db.add(Session(
            user_id=test_user.id,
            token=hash_token(token),
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            is_active=True,
        ))
        await test_db.commit()

        response = await client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert response.status_code == 401


class TestHealthEndpoints:
    """Tests for health check and root endpoints."""

    async def test_health_check(self, client: AsyncClient):
        """Test health check endpoint."""
        response = await client.get("/health")

        assert response.status_code == 200
        data = response.json()

        assert data["status"] == "healthy"
        assert "service" in data
        assert "version" in data
        assert "environment" not in data
        assert "stripe" not in data.get("components", {})
        assert "ai_providers" not in data.get("components", {})

    async def test_root_endpoint(self, client: AsyncClient):
        """Test root endpoint returns API info."""
        response = await client.get("/")

        assert response.status_code == 200
        data = response.json()

        assert "service" in data
        assert "version" in data
        assert "docs" in data
        assert data["docs"] == "/docs"


class TestGitHubOAuth:
    """GitHub OAuth must set the CSRF cookie on the redirect it returns."""

    async def test_authorize_redirect_sets_state_cookie(self, client: AsyncClient):
        from app.routers import auth as auth_mod

        previous_id = auth_mod.settings.github_client_id
        previous_secret = auth_mod.settings.github_client_secret
        auth_mod.settings.github_client_id = "test-client-id"
        auth_mod.settings.github_client_secret = "test-client-secret"
        try:
            response = await client.get("/auth/github", follow_redirects=False)
        finally:
            auth_mod.settings.github_client_id = previous_id
            auth_mod.settings.github_client_secret = previous_secret

        assert response.status_code == 307
        assert response.headers["location"].startswith(
            "https://github.com/login/oauth/authorize?"
        )
        cookie = response.headers.get("set-cookie", "")
        assert "__Host-oauth_state=" in cookie
        assert "HttpOnly" in cookie
        assert "Secure" in cookie
        assert "samesite=strict" in cookie.lower()

    def test_verified_github_email_ignores_unverified_and_profile(self):
        from app.routers.auth import verified_github_email

        assert verified_github_email([
            {"email": "unverified@example.com", "primary": True, "verified": False},
        ]) is None
        assert verified_github_email([
            {"email": "other@example.com", "primary": False, "verified": True},
            {"email": "primary@example.com", "primary": True, "verified": True},
        ]) == "primary@example.com"
