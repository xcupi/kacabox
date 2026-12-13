from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Sample, SampleRelation
from app.schemas.sample import GraphEdge, GraphNode, IntelGraphOut


def sync_sample_relations(db: Session, sample: Sample) -> None:
    """Persist normalized SampleRelation edges from extracted IOCs, YARA hits, and malware family."""
    # Preserve explicit file-extraction/drop relations while rebuilding auto-extracted IOC relations
    db.query(SampleRelation).filter(
        SampleRelation.sample_sha256 == sample.sha256,
        SampleRelation.relation_type.notin_(["extracted_file", "extracted_from", "dropped"]),
    ).delete(synchronize_session=False)

    iocs = sample.extracted_iocs or {}
    relations: list[SampleRelation] = []

    if sample.malware_family:
        relations.append(
            SampleRelation(
                sample_sha256=sample.sha256,
                target_type="family",
                target_value=sample.malware_family,
                relation_type="classified_as",
            )
        )

    for dom in iocs.get("domains", [])[:25]:
        relations.append(
            SampleRelation(
                sample_sha256=sample.sha256,
                target_type="domain",
                target_value=dom,
                relation_type="extracted_ioc",
            )
        )

    for ip in iocs.get("ips", [])[:25]:
        relations.append(
            SampleRelation(
                sample_sha256=sample.sha256,
                target_type="ip",
                target_value=ip,
                relation_type="extracted_ioc",
            )
        )

    for url in iocs.get("urls", [])[:20]:
        relations.append(
            SampleRelation(
                sample_sha256=sample.sha256,
                target_type="url",
                target_value=url,
                relation_type="extracted_ioc",
            )
        )

    for ind in sample.indicators:
        if ind.source == "yara":
            rule_name = (ind.evidence or {}).get("rule") or ind.title
            relations.append(
                SampleRelation(
                    sample_sha256=sample.sha256,
                    target_type="yara_rule",
                    target_value=rule_name,
                    relation_type="matched_rule",
                )
            )

    db.add_all(relations)
    db.flush()


def build_intel_graph(db: Session, sample: Sample) -> IntelGraphOut:
    """Build Unified Intel Graph including cross-sample pivots on shared IOCs / families."""
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []

    root_id = f"sample:{sample.sha256}"
    nodes[root_id] = GraphNode(
        id=root_id,
        label=sample.filename,
        node_type="root_sample",
        metadata={
            "sha256": sample.sha256,
            "verdict": sample.verdict,
            "threat_score": sample.threat_score,
        },
    )

    pivot_targets: list[tuple[str, str]] = []
    for rel in sample.relations:
        target_id = f"{rel.target_type}:{rel.target_value}"
        if target_id not in nodes:
            nodes[target_id] = GraphNode(
                id=target_id,
                label=rel.target_value,
                node_type=rel.target_type,
                metadata=rel.metadata_json or {},
            )
        edges.append(GraphEdge(source=root_id, target=target_id, label=rel.relation_type))
        if rel.target_type in {"domain", "ip", "family", "yara_rule"}:
            pivot_targets.append((rel.target_type, rel.target_value))

    # Cross-sample pivot: find up to 10 other samples sharing the same IOC/family/YARA rule
    if pivot_targets:
        target_values = [v for _, v in pivot_targets]
        related_rows = (
            db.execute(
                select(SampleRelation, Sample)
                .join(Sample, Sample.sha256 == SampleRelation.sample_sha256)
                .where(
                    SampleRelation.target_value.in_(target_values),
                    SampleRelation.sample_sha256 != sample.sha256,
                )
                .limit(15)
            )
            .all()
        )
        for rel_row, other_sample in related_rows:
            other_id = f"sample:{other_sample.sha256}"
            target_id = f"{rel_row.target_type}:{rel_row.target_value}"
            if target_id not in nodes:
                continue
            if other_id not in nodes:
                nodes[other_id] = GraphNode(
                    id=other_id,
                    label=other_sample.filename,
                    node_type="related_sample",
                    metadata={
                        "sha256": other_sample.sha256,
                        "verdict": other_sample.verdict,
                        "threat_score": other_sample.threat_score,
                    },
                )
            edges.append(GraphEdge(source=other_id, target=target_id, label=rel_row.relation_type))

    return IntelGraphOut(nodes=list(nodes.values()), edges=edges)
