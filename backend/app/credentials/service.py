"""Credential encryption.

Plaintext exists in exactly two places: the moment a credential is written (the
caller hands us the secret) and the moment the Worker decrypts it to use it.
In between it is Fernet ciphertext in MySQL.

The master key comes from the environment — preferably
``OPSPILOT_MASTER_KEY_FILE``, so the key is not stored next to the ciphertext
it protects. ``Settings.resolve_master_key`` refuses group/world-readable key
files.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from backend.app.audit.service import write_audit
from backend.app.core.errors import Conflict, Forbidden, NotFound, ValidationError
from backend.app.core.logging import get_logger
from backend.app.core.settings import Settings, get_settings
from backend.app.credentials.models import (
    CONFIG_REF_KINDS,
    CRED_ENV_FILE,
    CREDENTIAL_ACTIVE,
    CREDENTIAL_KINDS,
    GRANTABLE_KINDS,
    SSH_BINDING_KINDS,
    Credential,
)
from backend.app.db.base import utcnow

log = get_logger(__name__)

__all__ = ["CredentialService", "CredentialWriteError"]


class CredentialWriteError(ValidationError):
    """Raised when a credential payload cannot be stored or read back."""


@dataclass(frozen=True, slots=True)
class CredentialView:
    """Everything about a credential that is safe to return to a client.

    Deliberately has no field for the payload. If a future endpoint needs to
    show a secret, that is a bug — not a reason to widen this type.
    """

    id: int
    name: str
    kind: str
    description: str
    status: str
    secret_ref: str
    fingerprint: str
    meta: dict[str, object] | None
    used_at: object
    owner_user_id: int | None
    config_ref_user_ids: list[int]
    created_at: object
    updated_at: object


def _fernet(settings: Settings | None = None) -> Fernet:
    cfg = settings or get_settings()
    raw = cfg.resolve_master_key()
    try:
        return Fernet(raw.encode("utf-8"))
    except (ValueError, TypeError) as exc:  # pragma: no cover - config error path
        raise CredentialWriteError(
            "master key is not a valid Fernet key; generate one with "
            "cryptography.fernet.Fernet.generate_key()"
        ) from exc


def public_fingerprint(value: str) -> str:
    """A stable, non-secret fingerprint of a credential payload.

    Used so an operator can tell two private keys apart without seeing either.
    This is a digest of the material, not the material itself — but it is still
    derived from a secret, so it never goes into an audit snapshot either.
    """
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"SHA256:{digest[:32]}"


def _validate_bundle_payload(kind: str, secret: str) -> None:
    """An ``env_file`` bundle must be a JSON object of string entries.

    Checked at write time so a malformed bundle fails where the operator
    can fix it, not at deploy time on the worker. The payload itself is
    never echoed in the error.
    """
    if kind != CRED_ENV_FILE:
        return
    try:
        decoded = json.loads(secret)
    except ValueError as exc:
        raise ValidationError(
            'env_file credential secret must be a JSON object, e.g. {"KEY": "value"}'
        ) from exc
    if not isinstance(decoded, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in decoded.items()
    ):
        raise ValidationError("env_file credential secret must map strings to strings")


class CredentialService:
    """Read/write credentials against a session."""

    def __init__(self, session: Session, settings: Settings | None = None) -> None:
        self.session = session
        self.settings = settings or get_settings()

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------
    def get(self, credential_id: int) -> Credential | None:
        return self.session.get(Credential, credential_id)

    def get_by_name(self, name: str) -> Credential | None:
        from sqlalchemy import select

        return self.session.scalar(select(Credential).where(Credential.name == name))

    def require(self, credential_id: int) -> Credential:
        row = self.get(credential_id)
        if row is None:
            raise NotFound(f"credential {credential_id} not found")
        return row

    #: Holding this (admin-only in the default roles) may use/claim any
    #: bundle, including legacy ownerless ones. Operator does not hold it.
    PRIVILEGED_PERMISSION = "credential.delete"

    @classmethod
    def _is_privileged(cls, actor_permissions: frozenset[str] | set[str]) -> bool:
        return cls.PRIVILEGED_PERMISSION in actor_permissions

    @classmethod
    def can_use_credential(
        cls, row: Credential, *, actor_id: int | None,
        actor_permissions: frozenset[str] | set[str] = frozenset(),
    ) -> bool:
        """Borrow = owner, explicit grant, or privileged.

        One model for every borrowing path: an ``env_file`` bundle via
        ``config_ref`` and an ``ssh_key`` via server binding. Without the
        SSH half, ``credential_id`` was a bearer handle — any operator
        could bind someone else's root key to a server entry of their own
        (or repoint a production server at it) and deploy an artifact of
        their choosing as root. Ownerless legacy rows are borrowable by
        privileged holders only.
        """
        if cls._is_privileged(actor_permissions):
            return True
        if actor_id is None:
            return False
        if row.owner_user_id is not None and row.owner_user_id == actor_id:
            return True
        return actor_id in [int(u) for u in (row.config_ref_user_ids or [])]

    @classmethod
    def can_manage_credential(
        cls, row: Credential, *, actor_id: int | None,
        actor_permissions: frozenset[str] | set[str] = frozenset(),
    ) -> bool:
        """Manage = owner or privileged. A grant is *use* only.

        Granting used to imply managing: a granted operator could
        re-grant to anyone, revoke others, rotate the payload or
        reclassify the bundle — quietly widening who receives the
        secrets. ``can_use`` (borrow for a deploy/template, bind to a
        server) and ``can_manage`` (change who/what the credential is)
        are separate. Ownerless legacy rows are manageable by
        privileged holders only, exactly as before.
        """
        if cls._is_privileged(actor_permissions):
            return True
        return (
            actor_id is not None
            and row.owner_user_id is not None
            and row.owner_user_id == actor_id
        )

    # Names from when only config_ref bundles had ownership; the model
    # above now covers SSH credentials too.
    can_use_config_ref = can_use_credential
    can_manage_config_ref = can_manage_credential

    def require_config_ref(
        self, config_ref: str, *, actor_id: int | None = None,
        actor_permissions: frozenset[str] | set[str] = frozenset(),
    ) -> Credential | None:
        """Validate a caller-supplied ``config_ref``; ``""`` means none.

        Kind/active checks alone left ``cred:<id>`` a bearer handle: any
        ``template.apply`` holder could enumerate ids and borrow any
        env_file bundle. The caller must now also be the bundle's owner,
        be on its explicit grant list, or hold the privileged permission.
        Every refusal uses the same message, so the endpoint is not an
        existence/kind/ownership oracle for probing credential ids.
        """
        ref = (config_ref or "").strip()
        if not ref:
            return None
        from sqlalchemy import select

        row = None
        if re.fullmatch(r"cred:[1-9][0-9]{0,17}", ref):
            row = self.session.scalar(
                select(Credential).where(Credential.secret_ref == ref)
            )
        if (
            row is None
            or row.kind not in CONFIG_REF_KINDS
            or row.status != CREDENTIAL_ACTIVE
            or not self.can_use_credential(
                row, actor_id=actor_id, actor_permissions=actor_permissions
            )
        ):
            raise ValidationError(
                "config_ref must reference an active env_file credential bundle "
                "you own or have been granted"
            )
        return row

    def require_ssh_credential(
        self, credential_id: int, *, actor_id: int | None = None,
        actor_permissions: frozenset[str] | set[str] = frozenset(),
    ) -> Credential:
        """Validate a caller-supplied server ``credential_id`` binding.

        The SSH counterpart of :meth:`require_config_ref`: the credential
        must be an active ``ssh_key`` (the only kind the Worker will load
        for a server session) and the caller must own it, hold an explicit
        grant, or be privileged. Every refusal — missing, wrong kind,
        retired, someone else's — uses the same message, so binding is
        not an existence/kind/ownership oracle for probing credential ids.
        """
        row = self.get(credential_id)
        if (
            row is None
            or row.kind not in SSH_BINDING_KINDS
            or row.status != CREDENTIAL_ACTIVE
            or not self.can_use_credential(
                row, actor_id=actor_id, actor_permissions=actor_permissions
            )
        ):
            raise ValidationError(
                "credential_id must reference an active ssh_key credential "
                "you own or have been granted"
            )
        return row

    def require_bundle_manager(
        self, credential_id: int, *, actor_id: int | None,
        actor_permissions: frozenset[str] | set[str] = frozenset(),
    ) -> Credential:
        """Owner/privileged gate for credential management, every kind.

        Rotating, retiring, reclassifying or granting a credential
        changes who gets its secrets; a non-owner operator must not do
        any of those. This used to wave non-``env_file`` kinds through,
        so an operator could rotate someone else's root ``ssh_key`` —
        every server bound to it would then run with a key the operator
        chose. Ownerless legacy rows: privileged holders only.
        """
        row = self.require(credential_id)
        if not self.can_manage_credential(
            row, actor_id=actor_id, actor_permissions=actor_permissions
        ):
            raise Forbidden(
                "only the credential owner or an administrator may manage it"
            )
        return row

    def grant_config_ref(
        self, credential_id: int, *, user_id: int, actor_id: int | None,
        actor_permissions: frozenset[str] | set[str] = frozenset(), revoke: bool = False,
    ) -> Credential:
        """Grant/revoke one user's right to *borrow* this credential.

        Covers both borrowing paths — ``env_file`` via ``config_ref`` and
        ``ssh_key`` via server binding — through the one
        ``config_ref_user_ids`` list. Manage-gated: a borrower cannot
        re-grant. Kinds nobody can borrow (``ssh_password``,
        ``sudo_password``) are refused rather than recording a grant
        that would silently go live if they ever become borrowable.
        """
        row = self.require_bundle_manager(
            credential_id, actor_id=actor_id, actor_permissions=actor_permissions
        )
        if row.kind not in GRANTABLE_KINDS:
            raise ValidationError(
                "credential grants apply to env_file bundles and ssh_key "
                "credentials only"
            )
        from backend.app.auth.models import User

        target = self.session.get(User, user_id)
        if target is None or target.status != "active":
            raise ValidationError(f"user {user_id} does not exist or is not active")
        grants = [int(u) for u in (row.config_ref_user_ids or [])]
        if revoke:
            grants = [u for u in grants if u != user_id]
        elif user_id not in grants and user_id != row.owner_user_id:
            grants.append(user_id)
        row.config_ref_user_ids = grants
        self.session.flush()
        write_audit(
            "credential.config_ref_revoke" if revoke else "credential.config_ref_grant",
            actor_id=actor_id, target_type="credential", target_id=str(row.id),
            snapshot={"name": row.name, "user_id": user_id},
        )
        return row

    def reclassify(
        self, credential_id: int, *, kind: str, actor_id: int | None,
        actor_permissions: frozenset[str] | set[str] = frozenset(),
    ) -> Credential:
        """Change a credential's kind — the upgrade path for old bundles.

        Before ``env_file`` existed, config bundles were stored mislabelled
        (e.g. ``ssh_password``) and config_ref stopped accepting them with
        no way back. Reclassifying to ``env_file`` decrypts and validates
        the payload is a JSON string map first; leaving ``env_file`` while
        an environment still references the bundle is refused. A legacy
        ownerless bundle claimed this way becomes the actor's.
        """
        if kind not in CREDENTIAL_KINDS:
            raise ValidationError(f"unknown credential kind: {kind!r}")
        row = self.require(credential_id)
        # Manage, not use: a granted borrower must not reclassify either.
        if not self.can_manage_credential(
            row, actor_id=actor_id, actor_permissions=actor_permissions
        ):
            raise Forbidden("only the bundle owner or an administrator may reclassify it")
        if kind == row.kind:
            return row
        if kind == CRED_ENV_FILE:
            _validate_bundle_payload(kind, self._decrypt(row.payload_encrypted))
        if row.kind == CRED_ENV_FILE:
            from sqlalchemy import select

            from backend.app.applications.models import AppEnvironment

            in_use = self.session.scalar(
                select(AppEnvironment.id).where(
                    AppEnvironment.config_ref == row.secret_ref
                ).limit(1)
            )
            if in_use is not None:
                raise Conflict(
                    "an environment still references this bundle as config_ref; "
                    "point it elsewhere before changing the kind"
                )
        old_kind = row.kind
        row.kind = kind
        if row.owner_user_id is None and actor_id is not None:
            row.owner_user_id = actor_id
        self.session.flush()
        write_audit(
            "credential.reclassify", actor_id=actor_id,
            target_type="credential", target_id=str(row.id),
            snapshot={"name": row.name, "from_kind": old_kind, "to_kind": kind},
        )
        return row

    def list_all(self, *, include_retired: bool = False) -> list[Credential]:
        from sqlalchemy import select

        stmt = select(Credential).order_by(Credential.id)
        if not include_retired:
            stmt = stmt.where(Credential.status == CREDENTIAL_ACTIVE)
        return list(self.session.scalars(stmt))

    @staticmethod
    def to_view(row: Credential) -> CredentialView:
        """Project to the client-safe shape. Never includes the payload."""
        return CredentialView(
            id=row.id,
            name=row.name,
            kind=row.kind,
            description=row.description,
            status=row.status,
            secret_ref=row.secret_ref,
            fingerprint=row.fingerprint,
            meta=row.meta_json,
            used_at=row.used_at,
            owner_user_id=row.owner_user_id,
            config_ref_user_ids=[int(u) for u in (row.config_ref_user_ids or [])],
            created_at=row.created_at,
            updated_at=row.updated_at,
        )

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------
    def create(
        self,
        *,
        name: str,
        kind: str,
        secret: str,
        description: str = "",
        meta: dict[str, object] | None = None,
        owner_user_id: int | None = None,
    ) -> Credential:
        if kind not in CREDENTIAL_KINDS:
            raise ValidationError(f"unknown credential kind: {kind!r}")
        if not secret:
            raise ValidationError("credential secret must not be empty")
        _validate_bundle_payload(kind, secret)
        if self.get_by_name(name) is not None:
            raise ValidationError(f"credential name {name!r} is already taken")

        payload = self._encrypt(secret)
        row = Credential(
            name=name,
            kind=kind,
            description=description,
            payload_encrypted=payload,
            secret_ref="",  # filled after we know the id
            fingerprint=public_fingerprint(secret),
            meta_json=meta,
            owner_user_id=owner_user_id,
            config_ref_user_ids=[],
        )
        self.session.add(row)
        self.session.flush()
        row.secret_ref = f"cred:{row.id}"
        self.session.flush()
        return row

    def rotate(self, credential_id: int, *, secret: str, actor_id: int | None = None) -> Credential:
        """Replace the payload of an existing credential.

        Rotation keeps the ``secret_ref`` stable so templates and tasks that
        reference it keep working. It is deliberately NOT a create+delete:
        that would break the reference and the audit trail.
        """
        if not secret:
            raise ValidationError("credential secret must not be empty")
        row = self.require(credential_id)
        _validate_bundle_payload(row.kind, secret)
        row.payload_encrypted = self._encrypt(secret)
        row.fingerprint = public_fingerprint(secret)
        row.used_at = None
        self.session.flush()
        write_audit(
            "credential.rotate",
            actor_id=actor_id,
            target_type="credential",
            target_id=str(row.id),
            snapshot={"name": row.name, "kind": row.kind, "fingerprint": row.fingerprint},
        )
        return row

    def retire(self, credential_id: int, *, actor_id: int | None = None) -> Credential:
        """Soft-delete. The row stays so audit history and old tasks resolve."""
        row = self.require(credential_id)
        row.status = "retired"
        self.session.flush()
        write_audit(
            "credential.retire",
            actor_id=actor_id,
            target_type="credential",
            target_id=str(row.id),
            snapshot={"name": row.name},
        )
        return row

    def mark_used(self, credential_id: int) -> None:
        row = self.get(credential_id)
        if row is not None:
            row.used_at = utcnow()
            self.session.flush()

    # ------------------------------------------------------------------
    # Secret material
    # ------------------------------------------------------------------
    def decrypt(self, credential_id: int) -> str:
        """Return the plaintext secret.

        **Only the Worker may call this**, at the moment the secret is needed.
        The result must never be logged, audited, or returned over HTTP.
        """
        row = self.require(credential_id)
        return self._decrypt(row.payload_encrypted)

    def _encrypt(self, secret: str) -> str:
        return _fernet(self.settings).encrypt(secret.encode("utf-8")).decode("ascii")

    def _decrypt(self, payload: str) -> str:
        try:
            return _fernet(self.settings).decrypt(payload.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise CredentialWriteError(
                "credential payload cannot be decrypted with the configured master key"
            ) from exc
