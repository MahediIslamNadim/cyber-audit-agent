"""Offline pytest suite for RT-13 Attack Graph Builder & Blast Radius Prioritizer."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import auth
import database
import main as app_main
from redteam_attack_graph import RedTeamAttackGraphEngine, analyze_attack_graph


SAMPLE_NODES = [
    {"node_id": "inet-gw", "label": "Public API Gateway", "node_type": "entry_point"},
    {"node_id": "app-01", "label": "FastAPI App Server", "node_type": "service"},
    {"node_id": "iam-role", "label": "Deployer SSH Key", "node_type": "secret"},
    {"node_id": "prod-db", "label": "Production PostgreSQL", "node_type": "crown_jewel"},
    {"node_id": "isolated-log", "label": "Offline Archive Node", "node_type": "host"},
]

SAMPLE_EDGES = [
    {
        "source": "inet-gw",
        "target": "app-01",
        "relation": "exposes",
        "technique": "T1190",
        "exploit_cost": 2,
    },
    {
        "source": "app-01",
        "target": "iam-role",
        "relation": "leaks_credential",
        "technique": "T1552",
        "exploit_cost": 2,
    },
    {
        "source": "iam-role",
        "target": "prod-db",
        "relation": "grants_access",
        "technique": "T1078",
        "exploit_cost": 1,
    },
    {
        "source": "app-01",
        "target": "prod-db",
        "relation": "sql_injection",
        "technique": "T1190",
        "exploit_cost": 3,
    },
]


def test_attack_graph_paths_choke_points_and_mermaid():
    analysis = analyze_attack_graph(SAMPLE_NODES, SAMPLE_EDGES)

    assert analysis["node_count"] == 5
    assert analysis["edge_count"] == 4
    assert analysis["paths_to_crown_jewels"] == 2
    assert analysis["reachable_crown_jewels"] == ["prod-db"]
    assert "isolated-log" not in analysis["reachable_nodes"]
    assert analysis["blast_radius_score"] >= 80
    assert analysis["risk_rating"] == "CRITICAL"

    # Both paths pass through inet-gw and app-01 (100% coverage choke points)
    top_chokes = {c["node_id"]: c["paths_severed"] for c in analysis["choke_points"]}
    assert top_chokes["app-01"] == 2
    assert top_chokes["inet-gw"] == 2
    assert "flowchart LR" in analysis["mermaid_diagram"]
    assert "T1190" in analysis["mermaid_diagram"]


def test_segmented_graph_has_zero_crown_jewel_paths():
    nodes = [
        {"node_id": "web", "label": "Public Web", "node_type": "entry_point"},
        {"node_id": "vault", "label": "Airgapped Vault", "node_type": "crown_jewel"},
    ]
    analysis = analyze_attack_graph(nodes, [])
    assert analysis["paths_to_crown_jewels"] == 0
    assert analysis["reachable_crown_jewels"] == []
    assert analysis["risk_rating"] == "LOW"
    assert analysis["choke_points"] == []


def test_attack_graph_validation_errors():
    with pytest.raises(ValueError, match="At least one node"):
        analyze_attack_graph([], [])

    with pytest.raises(ValueError, match="Duplicate node_id"):
        analyze_attack_graph(
            [
                {"node_id": "n1", "node_type": "host"},
                {"node_id": "n1", "node_type": "host"},
            ],
            [],
        )

    with pytest.raises(ValueError, match="not found in nodes"):
        analyze_attack_graph(
            [{"node_id": "n1", "node_type": "host"}],
            [{"source": "n1", "target": "missing"}],
        )

    with pytest.raises(ValueError, match="Self-loop"):
        analyze_attack_graph(
            [{"node_id": "n1", "node_type": "host"}],
            [{"source": "n1", "target": "n1"}],
        )


def test_engine_persistence_event_bus_and_fastapi_endpoints(tmp_path, monkeypatch):
    db_file = str(tmp_path / "rt13_graph.db")
    monkeypatch.setattr(database, "DB_NAME", db_file)
    database.init_db()

    emitted = []

    class DummyBus:
        def emit_sync(self, **kwargs):
            emitted.append(kwargs)

    engine = RedTeamAttackGraphEngine(event_bus=DummyBus())
    stored = engine.build_and_store(
        engagement_id="ENG-GRAPH-01",
        title="Prod VPS Perimeter to DB",
        nodes=SAMPLE_NODES,
        edges=SAMPLE_EDGES,
        created_by="analyst",
    )
    assert stored["graph_id"].startswith("agraph-")
    assert len(emitted) == 1
    assert emitted[0]["event_type"] == "redteam_attack_graph_critical"

    # FastAPI endpoint tests
    token = auth.create_access_token("nadim_admin", "admin")
    headers = {"Authorization": f"Bearer {token}"}
    client = TestClient(app_main.app)

    assert client.get("/api/redteam/attack-graphs").status_code == 401

    bad_resp = client.post(
        "/api/redteam/attack-graphs",
        headers=headers,
        json={"engagement_id": "ENG-API", "title": "Bad", "nodes": [], "edges": []},
    )
    assert bad_resp.status_code == 400

    create_resp = client.post(
        "/api/redteam/attack-graphs",
        headers=headers,
        json={
            "engagement_id": "ENG-API",
            "title": "Staging Attack Graph",
            "nodes": SAMPLE_NODES,
            "edges": SAMPLE_EDGES,
        },
    )
    assert create_resp.status_code == 200
    gid = create_resp.json()["graph_id"]

    list_resp = client.get("/api/redteam/attack-graphs?engagement_id=ENG-API", headers=headers)
    assert list_resp.status_code == 200
    assert list_resp.json()["count"] == 1

    detail_resp = client.get(f"/api/redteam/attack-graphs/{gid}", headers=headers)
    assert detail_resp.status_code == 200
    assert detail_resp.json()["paths_to_crown_jewels"] == 2

    assert client.get("/api/redteam/attack-graphs/agraph-missing", headers=headers).status_code == 404
