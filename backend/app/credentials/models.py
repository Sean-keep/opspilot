"""Credential storage.

A credential row holds **metadata plus an encrypted payload**. The plaintext
(private key, password) is never returned by the API and never written to a log
or an audit snapshot. Only the Worker decrypts it, at the moment it is needed.

``secret_ref`` is the stable handle a template or task refers to (``cred:<id>``)
and is the only thing ever stored in ``params_snapshot_json``.

Encryption is Fernet (AES-128-CBC + HMAC) with a master key supplied from the
environment — preferably ``OPSPILOT_MASTER_KEY_FILE``, so the key is not stored
next to the ciphertext it protects.
"""

from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, Any

from sqlalchemy import ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.dialects.mysql import JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db.base import (
    Base,
    BigIntPk,
    Name,
    ShortStatus,
    TimestampMixin,
    UTCDateTime,
)

if TYPE_CHECKING:  # pragma: no cover - import cycle guard
    from backend.app.inventory.models import Server

# Credential kinds. Explicit, short, never free text.
# These are *kind labels*, not secrets — S105 is a false positive here.
CRED_SSH_KEY = "ssh_key"
CRED_SSH_PASSWORD = "ssh_password"  # noqa: S105
CRED_SUDO_PASSWORD = "sudo_password"  # noqa: S105
#: A JSON object of config entries (``{"DB_PASS": "…"}``) referenced by an
#: environment's or template apply's ``config_ref``. This is the *only*
#: kind a ``config_ref`` may point at: without a dedicated kind, bundles
#: had to be stored mislabelled as e.g. ``ssh_password`` and any
#: ``cred:<id>`` a caller named was borrowed unchecked.
CRED_ENV_FILE = "env_file"
CREDENTIAL_KINDS = (CRED_SSH_KEY, CRED_SSH_PASSWORD, CRED_SUDO_PASSWORD, CRED_ENV_FILE)

#: Kinds a ``config_ref`` is allowed to resolve to.
CONFIG_REF_KINDS = frozenset({CRED_ENV_FILE})

#: Kinds a server may bind as its SSH credential. ``ssh_key`` only: the
#: Worker's credential loader refuses anything else (it stages a private
#: key file), and ``require_checkable`` already demanded ``ssh_key``, so
#: binding e.g. ``ssh_password`` only ever produced a host that could
#: never run. If password auth is ever added to the Worker, widen this
#: and :data:`GRANTABLE_KINDS` together.
SSH_BINDING_KINDS = frozenset({CRED_SSH_KEY})

#: Kinds whose *borrow* rights can be granted to another user through
#: ``config_ref_user_ids`` — exactly the kinds some path lets a non-owner
#: borrow (``env_file`` via ``config_ref``, ``ssh_key`` via server
#: binding). Granting a kind nobody can borrow would be dead config that
#: silently goes live if that kind becomes borrowable later.
GRANTABLE_KINDS = frozenset({CRED_ENV_FILE, CRED_SSH_KEY})

CREDENTIAL_ACTIVE = "active"
CREDENTIAL_RETIRED = "retired"
CREDENTIAL_STATUSES = (CREDENTIAL_ACTIVE, CREDENTIAL_RETIRED)


class Credential(Base, TimestampMixin):
    """An encrypted secret plus the metadata that is safe to show."""

    __tablename__ = "ops_credentials"
    __table_args__ = (UniqueConstraint("name", name="uq_ops_credentials_name"),)

    id: Mapped[int] = mapped_column(BigIntPk, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(Name, nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False, default=CRED_SSH_KEY)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(ShortStatus, nullable=False, default=CREDENTIAL_ACTIVE)

    # The handle used by templates and task parameters. Derived from id, but
    # stored so a reference survives a re-import. Never a secret.
    secret_ref: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)

    # Fernet ciphertext. NEVER selected into an API response.
    payload_encrypted: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # Public, non-secret fingerprint (e.g. an SSH public key fingerprint) so an
    # operator can tell two keys apart without seeing either of them.
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    # Free-form non-secret metadata (key type, comment, rotation date …).
    meta_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    used_at: Mapped[dt.datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # Ownership binding: who may borrow this credential — an ``env_file``
    # bundle through an environment / template apply ``config_ref``, or an
    # ``ssh_key`` by binding it to a server. NULL = legacy row created
    # before ownership existed; only a privileged holder (credential.delete,
    # admin by default) may use or claim it. ``config_ref_user_ids`` is the
    # explicit per-credential grant list (user ids) the owner/privileged
    # added; despite the name it now covers SSH borrowing too.
    owner_user_id: Mapped[int | None] = mapped_column(
        BigIntPk, ForeignKey("ops_users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    config_ref_user_ids: Mapped[list[int] | None] = mapped_column(JSON, nullable=True)

    servers: Mapped[list[Server]] = relationship(back_populates="credential")

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Credential id={self.id} name={self.name!r} kind={self.kind!r}>"
