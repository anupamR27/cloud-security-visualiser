from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


MAX_SCENARIO_NODES = 100
MAX_SCENARIO_EDGES = 500


class Node(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(max_length=128)
    name: str = Field(max_length=512)
    type: Literal["internet", "compute", "database"]
    public: bool
    sensitive: bool


class Edge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(max_length=128)
    target: str = Field(max_length=128)
    protocol: str = Field(max_length=32)
    port: int = Field(ge=1, le=65535)
    reason: str = Field(max_length=2000)


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(max_length=128)
    name: str = Field(max_length=512)
    description: str = Field(max_length=20000)
    nodes: list[Node] = Field(max_length=MAX_SCENARIO_NODES)
    edges: list[Edge] = Field(max_length=MAX_SCENARIO_EDGES)

    @model_validator(mode="after")
    def validate_graph_references(self) -> Self:
        node_ids = [node.id for node in self.nodes]
        duplicate_ids = sorted(
            node_id for node_id in set(node_ids) if node_ids.count(node_id) > 1
        )
        if duplicate_ids:
            raise ValueError(
                f"Duplicate node IDs are not allowed: {', '.join(duplicate_ids)}"
            )

        known_node_ids = set(node_ids)
        missing_node_ids = sorted(
            {
                node_id
                for edge in self.edges
                for node_id in (edge.source, edge.target)
                if node_id not in known_node_ids
            }
        )
        if missing_node_ids:
            raise ValueError(
                "Edges reference nonexistent node IDs: "
                f"{', '.join(missing_node_ids)}"
            )

        return self


class Finding(BaseModel):
    resource: str
    severity: Literal["high", "critical"]
    explanation: str
    remediation: str


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(max_length=128)
