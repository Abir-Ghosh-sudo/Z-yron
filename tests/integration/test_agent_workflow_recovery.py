"""Database-backed integration coverage for connected-agent and workflow leases."""
from __future__ import annotations

import os
from uuid import uuid4

import pytest

pytestmark = pytest.mark.skipif(
    not os.getenv("DATABASE_URL"),
    reason="PostgreSQL integration requires DATABASE_URL and applied migrations",
)


@pytest.mark.asyncio
async def test_connected_agent_handshake_task_claim_and_completion_roundtrip():
    from zyron_api.agents.service import hash_connection_token
    from zyron_api.persistence.agents import (
        create_agent_connection, heartbeat_agent_connection, revoke_agent_connection,
    )
    from zyron_api.persistence.agent_tasks import (
        create_agent_task, claim_agent_task, complete_agent_task, get_agent_task,
    )
    from zyron_api.persistence.db_pool import connection

    owner = "integration-" + uuid4().hex
    token_hash = hash_connection_token("zyr_agent_integration_" + uuid4().hex)
    row = await create_agent_connection(
        owner_id=owner,
        agent_id="integration-agent",
        display_name="Integration Agent",
        protocol="bridge",
        capabilities=["reasoning", "structured_output"],
        metadata={"runtime": "pytest"},
        token_hash=token_hash,
    )
    connection_id = row["agent_connection_id"]
    task_id = None
    try:
        heartbeat = await heartbeat_agent_connection(
            token_hash=token_hash,
            capabilities=["reasoning", "structured_output"],
            metadata={"version": "integration"},
        )
        assert heartbeat is not None
        assert heartbeat["status"] == "active"

        queued = await create_agent_task(
            owner_id=owner,
            connection_id=connection_id,
            scope_snapshot_id="integration-scope-" + uuid4().hex,
            objective="Return a deterministic integration health result.",
            required_capabilities=["reasoning"],
            max_attempts=2,
        )
        assert queued is not None
        task_id = queued["task_id"]

        claimed = await claim_agent_task(token_hash=token_hash, lease_seconds=30)
        assert claimed is not None
        assert claimed["task_id"] == task_id
        assert claimed["attempt"] == 1

        completed = await complete_agent_task(
            token_hash=token_hash,
            task_id=task_id,
            output={"status": "connected", "integration": True},
            error_code=None,
            execution_metadata={"provider": "test-bridge", "output_bytes": 40},
        )
        assert completed is not None
        assert completed["status"] == "succeeded"
        stored = await get_agent_task(task_id=task_id, owner_id=owner)
        assert stored is not None
        assert stored["output_json"]["integration"] is True
    finally:
        await revoke_agent_connection(connection_id=connection_id, owner_id=owner)
        async with connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("DELETE FROM agent_tasks WHERE owner_id=%s", (owner,))
                await cur.execute("DELETE FROM agent_connections WHERE owner_id=%s", (owner,))


@pytest.mark.asyncio
async def test_workflow_database_lease_recovers_after_simulated_worker_crash():
    from zyron_api.persistence.db_pool import connection
    from zyron_api.persistence.workflows import (
        claim_recoverable_workflows, create_workflow_checkpoint, renew_workflow_lease,
    )

    workflow_id = uuid4()
    owner = "recovery-integration-" + uuid4().hex
    scope_id = "scope-" + uuid4().hex
    try:
        await create_workflow_checkpoint(
            workflow_id=workflow_id,
            owner_id=owner,
            scope_snapshot_id=scope_id,
            plan={"tasks": [{"task_id": "recon", "agent_id": "agent-1"}]},
            state={"results": {}, "events": [{"event": "task.started", "task_id": "recon"}]},
            status="running",
        )
        # Simulate a process crash after the durable initial checkpoint.
        async with connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "UPDATE agent_workflows SET lease_until=NOW()-INTERVAL '1 second' WHERE workflow_id=%s",
                    (workflow_id,),
                )
        first_claim = await claim_recoverable_workflows(limit=10, lease_seconds=30, owner_id=owner)
        claimed = [item for item in first_claim if item["workflow_id"] == workflow_id]
        assert len(claimed) == 1
        assert claimed[0]["owner_id"] == owner
        assert claimed[0]["state_json"]["events"][0]["task_id"] == "recon"
        assert await renew_workflow_lease(
            workflow_id=workflow_id, owner_id=owner,
            expected_version=claimed[0]["version"], lease_seconds=30,
        )

        # A second worker cannot acquire the live lease.
        second_claim = await claim_recoverable_workflows(limit=10, lease_seconds=30)
        assert all(item["workflow_id"] != workflow_id for item in second_claim)

        # Simulate a process crash by expiring the lease, then prove another worker
        # can atomically reclaim the durable checkpoint.
        async with connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "UPDATE agent_workflows SET lease_until=NOW()-INTERVAL '1 second' WHERE workflow_id=%s",
                    (workflow_id,),
                )
        recovered = await claim_recoverable_workflows(limit=10, lease_seconds=30)
        assert any(item["workflow_id"] == workflow_id for item in recovered)
    finally:
        async with connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("DELETE FROM agent_workflows WHERE workflow_id=%s", (workflow_id,))
