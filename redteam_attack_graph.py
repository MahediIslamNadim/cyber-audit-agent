"""RT-13: Attack Graph Builder & Blast Radius Prioritizer.

Models authorized Red Teaming engagements as directed asset/vulnerability graphs,
computes shortest & highest-risk attack paths from entry points to crown jewels,
identifies highest-ROI remediation choke points, calculates Blast Radius scores
(0-100), generates Mermaid diagrams, and persists reports in SQLite (WAL mode).
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import database

DEFAULT_NODE_WEIGHTS: Dict[str, int] = {
    "entry_point": 60,
    "host": 50,
    "service": 55,
    "identity": 75,
    "secret": 85,
    "vulnerability": 70,
    "crown_jewel": 100,
}

VALID_NODE_TYPES: Set[str] = set(DEFAULT_NODE_WEIGHTS.keys())


def _risk_rating(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _sanitize_mermaid_label(text: str) -> str:
    return text.replace('"', "'").replace("\n", " ").strip()[:60]


def _normalize_graph(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    if not nodes:
        raise ValueError("At least one node is required.")

    node_map: Dict[str, Dict[str, Any]] = {}
    for raw in nodes:
        node_id = str(raw.get("node_id", "")).strip()
        if not node_id:
            raise ValueError("Each node must have a non-empty node_id.")
        if node_id in node_map:
            raise ValueError(f"Duplicate node_id: {node_id}")

        node_type = str(raw.get("node_type", "host")).strip().lower()
        if node_type not in VALID_NODE_TYPES:
            raise ValueError(
                f"Invalid node_type '{node_type}' for node '{node_id}'. "
                f"Must be one of: {sorted(VALID_NODE_TYPES)}"
            )

        raw_weight = raw.get("risk_weight", DEFAULT_NODE_WEIGHTS[node_type])
        try:
            weight = int(raw_weight)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid risk_weight for node '{node_id}'.") from exc
        if weight < 0 or weight > 100:
            raise ValueError(f"risk_weight for node '{node_id}' must be between 0 and 100.")

        is_entry = bool(raw.get("is_entry_point", node_type == "entry_point"))
        is_crown = bool(raw.get("is_crown_jewel", node_type == "crown_jewel"))
        label = str(raw.get("label", node_id)).strip() or node_id

        node_map[node_id] = {
            "node_id": node_id,
            "label": label,
            "node_type": node_type,
            "risk_weight": weight,
            "is_entry_point": is_entry,
            "is_crown_jewel": is_crown,
            "metadata": raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {},
        }

    norm_edges: List[Dict[str, Any]] = []
    for raw_edge in edges or []:
        src = str(raw_edge.get("source", "")).strip()
        dst = str(raw_edge.get("target", "")).strip()
        if src not in node_map:
            raise ValueError(f"Edge source '{src}' not found in nodes.")
        if dst not in node_map:
            raise ValueError(f"Edge target '{dst}' not found in nodes.")
        if src == dst:
            raise ValueError(f"Self-loop edge not allowed on node '{src}'.")

        try:
            cost = int(raw_edge.get("exploit_cost", 3))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid exploit_cost on edge {src}->{dst}.") from exc
        if cost < 1 or cost > 10:
            raise ValueError(f"exploit_cost on edge {src}->{dst} must be between 1 and 10.")

        norm_edges.append(
            {
                "source": src,
                "target": dst,
                "relation": str(raw_edge.get("relation", "pivots_to")).strip() or "pivots_to",
                "technique": str(raw_edge.get("technique", "")).strip(),
                "exploit_cost": cost,
            }
        )

    return node_map, norm_edges


def analyze_attack_graph(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    max_depth: int = 8,
    max_paths: int = 50,
) -> Dict[str, Any]:
    """Compute reachable blast radius, ranked crown-jewel paths, and choke points."""
    node_map, norm_edges = _normalize_graph(nodes, edges)

    adj: Dict[str, List[Dict[str, Any]]] = {nid: [] for nid in node_map}
    for edge in norm_edges:
        adj[edge["source"]].append(edge)

    entry_ids = [nid for nid, n in node_map.items() if n["is_entry_point"]]
    crown_ids = {nid for nid, n in node_map.items() if n["is_crown_jewel"]}

    # 1. Reachability BFS from all entry points
    reachable: Set[str] = set()
    bfs_queue: deque[str] = deque(entry_ids)
    for eid in entry_ids:
        reachable.add(eid)
    while bfs_queue:
        curr = bfs_queue.popleft()
        for edge in adj[curr]:
            nxt = edge["target"]
            if nxt not in reachable:
                reachable.add(nxt)
                bfs_queue.append(nxt)

    reachable_crowns = sorted(nid for nid in crown_ids if nid in reachable)

    # 2. Bounded simple-path discovery from entry points to crown jewels
    discovered_paths: List[Dict[str, Any]] = []
    safe_depth = max(1, min(int(max_depth), 12))
    safe_max_paths = max(1, min(int(max_paths), 200))

    for start in entry_ids:
        stack: List[Tuple[str, List[str], List[Dict[str, Any]], int]] = [
            (start, [start], [], 0)
        ]
        while stack and len(discovered_paths) < safe_max_paths:
            curr, path_nodes, path_edges, total_cost = stack.pop()
            if curr in crown_ids and len(path_nodes) >= 1:
                avg_weight = sum(node_map[n]["risk_weight"] for n in path_nodes) / len(path_nodes)
                # Higher weight and lower exploit cost -> higher path risk (0-100)
                hop_penalty = max(0, (len(path_edges) - 1) * 4)
                cost_penalty = min(40, total_cost * 3)
                path_risk = max(10, min(100, int(round(avg_weight - cost_penalty - hop_penalty + 25))))
                discovered_paths.append(
                    {
                        "entry_point": start,
                        "crown_jewel": curr,
                        "nodes": path_nodes,
                        "hops": len(path_edges),
                        "total_exploit_cost": total_cost,
                        "path_risk_score": path_risk,
                        "techniques": [e["technique"] for e in path_edges if e["technique"]],
                    }
                )
                continue

            if len(path_edges) >= safe_depth:
                continue

            for edge in adj[curr]:
                nxt = edge["target"]
                if nxt not in path_nodes:
                    stack.append(
                        (
                            nxt,
                            path_nodes + [nxt],
                            path_edges + [edge],
                            total_cost + edge["exploit_cost"],
                        )
                    )

    discovered_paths.sort(
        key=lambda p: (-p["path_risk_score"], p["total_exploit_cost"], p["hops"])
    )

    # 3. Remediation Choke Points (nodes that sever the most paths to crown jewels)
    choke_counts: Dict[str, int] = {}
    total_paths = len(discovered_paths)
    for path in discovered_paths:
        # Exclude the crown jewel destination itself when ranking upstream choke points
        upstream = path["nodes"][:-1] if len(path["nodes"]) > 1 else path["nodes"]
        for nid in upstream:
            choke_counts[nid] = choke_counts.get(nid, 0) + 1

    choke_points: List[Dict[str, Any]] = []
    for nid, count in sorted(
        choke_counts.items(),
        key=lambda kv: (-kv[1], -node_map[kv[0]]["risk_weight"], kv[0]),
    )[:10]:
        pct = round((count / total_paths) * 100.0, 1) if total_paths > 0 else 0.0
        choke_points.append(
            {
                "node_id": nid,
                "label": node_map[nid]["label"],
                "node_type": node_map[nid]["node_type"],
                "paths_severed": count,
                "coverage_pct": pct,
                "recommendation": (
                    f"Prioritize isolating or hardening '{node_map[nid]['label']}' "
                    f"({node_map[nid]['node_type']}) to break {count}/{total_paths} "
                    f"({pct}%) attack paths to crown jewels."
                ),
            }
        )

    # 4. Blast Radius Score (0-100)
    total_nodes = len(node_map)
    reachable_ratio = len(reachable) / total_nodes if total_nodes > 0 else 0.0
    crown_ratio = len(reachable_crowns) / len(crown_ids) if crown_ids else 0.0
    top_path_risk = discovered_paths[0]["path_risk_score"] if discovered_paths else 0

    if not entry_ids:
        blast_score = 0
    else:
        raw_score = (crown_ratio * 55.0) + (reachable_ratio * 25.0) + ((top_path_risk / 100.0) * 20.0)
        blast_score = max(0, min(100, int(round(raw_score))))

    # 5. Mermaid Flowchart Diagram
    mermaid_lines = ["flowchart LR"]
    for nid, node in node_map.items():
        safe_id = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in nid)
        safe_lbl = _sanitize_mermaid_label(f"{node['label']} [{node['node_type']}]")
        mermaid_lines.append(f'  {safe_id}["{safe_lbl}"]')
    for edge in norm_edges:
        s_id = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in edge["source"])
        t_id = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in edge["target"])
        lbl = edge["technique"] or edge["relation"]
        mermaid_lines.append(f'  {s_id} -->|"{_sanitize_mermaid_label(lbl)}"| {t_id}')

    return {
        "node_count": total_nodes,
        "edge_count": len(norm_edges),
        "entry_point_count": len(entry_ids),
        "crown_jewel_count": len(crown_ids),
        "reachable_nodes": sorted(reachable),
        "reachable_ratio": round(reachable_ratio, 3),
        "reachable_crown_jewels": reachable_crowns,
        "paths_to_crown_jewels": total_paths,
        "attack_paths": discovered_paths,
        "choke_points": choke_points,
        "blast_radius_score": blast_score,
        "risk_rating": _risk_rating(blast_score),
        "mermaid_diagram": "\n".join(mermaid_lines),
    }


class RedTeamAttackGraphEngine:
    """SQLite-backed Attack Graph & Blast Radius persistence engine."""

    def __init__(self, db_path: Optional[str] = None, event_bus: Any = None) -> None:
        self._explicit_db_path = db_path
        self._event_bus = event_bus

    def _db_path(self) -> str:
        return self._explicit_db_path or database.DB_NAME

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path())
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def init_tables(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS redteam_attack_graphs (
                    graph_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    node_count INTEGER NOT NULL,
                    edge_count INTEGER NOT NULL,
                    paths_to_crown_jewels INTEGER NOT NULL,
                    blast_radius_score INTEGER NOT NULL,
                    risk_rating TEXT NOT NULL,
                    graph_json TEXT NOT NULL,
                    analysis_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    created_by TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_rt_attack_graphs_engagement
                ON redteam_attack_graphs(engagement_id, created_at)
                """
            )

    def build_and_store(
        self,
        engagement_id: str,
        title: str,
        nodes: List[Dict[str, Any]],
        edges: List[Dict[str, Any]],
        created_by: str = "system",
    ) -> Dict[str, Any]:
        eng = (engagement_id or "").strip()
        clean_title = (title or "").strip()
        if not eng:
            raise ValueError("engagement_id is required.")
        if not clean_title:
            raise ValueError("title is required.")

        analysis = analyze_attack_graph(nodes, edges)
        self.init_tables()

        graph_id = f"agraph-{uuid.uuid4().hex[:12]}"
        created_at = datetime.now(timezone.utc).isoformat()
        actor = (created_by or "system").strip() or "system"

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO redteam_attack_graphs (
                    graph_id, engagement_id, title, node_count, edge_count,
                    paths_to_crown_jewels, blast_radius_score, risk_rating,
                    graph_json, analysis_json, created_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    graph_id,
                    eng,
                    clean_title,
                    analysis["node_count"],
                    analysis["edge_count"],
                    analysis["paths_to_crown_jewels"],
                    analysis["blast_radius_score"],
                    analysis["risk_rating"],
                    json.dumps({"nodes": nodes, "edges": edges}),
                    json.dumps(analysis),
                    created_at,
                    actor,
                ),
            )

        if self._event_bus is not None and (
            analysis["reachable_crown_jewels"]
            or analysis["risk_rating"] in ("HIGH", "CRITICAL")
        ):
            try:
                self._event_bus.emit_sync(
                    event_type="redteam_attack_graph_critical",
                    source="RedTeamAttackGraphEngine",
                    message=(
                        f"Attack graph {graph_id} ({clean_title}): "
                        f"blast radius {analysis['blast_radius_score']}/100, "
                        f"{analysis['paths_to_crown_jewels']} path(s) to crown jewels"
                    ),
                    level="warning",
                    meta={
                        "graph_id": graph_id,
                        "engagement_id": eng,
                        "blast_radius_score": analysis["blast_radius_score"],
                        "risk_rating": analysis["risk_rating"],
                        "paths_to_crown_jewels": analysis["paths_to_crown_jewels"],
                    },
                )
            except Exception:
                pass

        return {
            "graph_id": graph_id,
            "engagement_id": eng,
            "title": clean_title,
            "created_at": created_at,
            "created_by": actor,
            **analysis,
        }

    def list_graphs(
        self,
        engagement_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        self.init_tables()
        safe_limit = max(1, min(int(limit), 200))
        eng = (engagement_id or "").strip()

        with self._connect() as conn:
            if eng:
                rows = conn.execute(
                    """
                    SELECT graph_id, engagement_id, title, node_count, edge_count,
                           paths_to_crown_jewels, blast_radius_score, risk_rating,
                           created_at, created_by
                    FROM redteam_attack_graphs
                    WHERE engagement_id = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (eng, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT graph_id, engagement_id, title, node_count, edge_count,
                           paths_to_crown_jewels, blast_radius_score, risk_rating,
                           created_at, created_by
                    FROM redteam_attack_graphs
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

        return [dict(r) for r in rows]

    def get_graph(self, graph_id: str) -> Optional[Dict[str, Any]]:
        self.init_tables()
        clean_id = (graph_id or "").strip()
        if not clean_id:
            return None

        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM redteam_attack_graphs WHERE graph_id = ?",
                (clean_id,),
            ).fetchone()
            if row is None:
                return None

        analysis = json.loads(row["analysis_json"])
        raw_graph = json.loads(row["graph_json"])
        return {
            "graph_id": row["graph_id"],
            "engagement_id": row["engagement_id"],
            "title": row["title"],
            "created_at": row["created_at"],
            "created_by": row["created_by"],
            "nodes": raw_graph.get("nodes", []),
            "edges": raw_graph.get("edges", []),
            **analysis,
        }
