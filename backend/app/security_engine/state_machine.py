"""Strict transaction state machine with valid transitions and audit trail."""

from enum import Enum
from typing import Dict, Set

from sqlalchemy.orm import Session

from app.models import SecuredTransaction, TransactionStateAudit


class TransactionState(str, Enum):
    INITIATED = "INITIATED"
    RISK_ANALYSIS_PENDING = "RISK_ANALYSIS_PENDING"
    AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED"
    DELAYED = "DELAYED"
    ON_HOLD = "ON_HOLD"
    APPROVED = "APPROVED"
    CANCELLED = "CANCELLED"
    REJECTED = "REJECTED"


# Explicit whitelist of valid state transitions
VALID_TRANSITIONS: Dict[TransactionState, Set[TransactionState]] = {
    TransactionState.INITIATED: {
        TransactionState.RISK_ANALYSIS_PENDING,
        TransactionState.CANCELLED,
        TransactionState.REJECTED,
    },
    TransactionState.RISK_ANALYSIS_PENDING: {
        TransactionState.AUTHENTICATION_REQUIRED,
        TransactionState.DELAYED,
        TransactionState.ON_HOLD,
        TransactionState.APPROVED,
        TransactionState.REJECTED,
        TransactionState.CANCELLED,
    },
    TransactionState.AUTHENTICATION_REQUIRED: {
        TransactionState.APPROVED,
        TransactionState.DELAYED,
        TransactionState.ON_HOLD,
        TransactionState.CANCELLED,
        TransactionState.REJECTED,
    },
    TransactionState.DELAYED: {
        TransactionState.AUTHENTICATION_REQUIRED,
        TransactionState.APPROVED,
        TransactionState.CANCELLED,
        TransactionState.REJECTED,
    },
    TransactionState.ON_HOLD: {
        TransactionState.AUTHENTICATION_REQUIRED,
        TransactionState.APPROVED,
        TransactionState.CANCELLED,
        TransactionState.REJECTED,
    },
    # Terminal states
    TransactionState.APPROVED: set(),
    TransactionState.CANCELLED: set(),
    TransactionState.REJECTED: set(),
}


class InvalidStateTransitionError(ValueError):
    """Raised when an illegal transaction state transition is attempted."""


def transition_state(
    db: Session,
    txn: SecuredTransaction,
    to_state: TransactionState,
    reason: str,
    actor: str = "system",
) -> TransactionStateAudit:
    """Validate and apply a state transition, recording an immutable audit entry."""
    current = TransactionState(txn.state)
    allowed = VALID_TRANSITIONS.get(current, set())
    if to_state not in allowed:
        raise InvalidStateTransitionError(
            f"Invalid transition from {current.value} to {to_state.value}."
        )

    from_state_val = current.value
    txn.state = to_state.value

    audit = TransactionStateAudit(
        secured_transaction_id=txn.id,
        from_state=from_state_val,
        to_state=to_state.value,
        actor=actor,
        reason=reason[:255],
    )
    db.add(audit)
    return audit
