from abc import ABC, abstractmethod
from typing import Dict, Any, List


class GenericStructuredIngestor(ABC):
    """Abstract Base Class enforcing structure for deterministic data ingestion."""

    @abstractmethod
    def load_source(self, file_path: str) -> Any:
        """Reads raw data from the filesystem or local package."""
        raise NotImplementedError

    @abstractmethod
    def transform(self, raw_data: Any) -> Dict[str, List[Dict[str, Any]]]:
        """Maps raw format into normalized dictionaries for nodes and edges."""
        raise NotImplementedError

    @abstractmethod
    def flush_to_graph(self, target_data: Dict[str, List[Dict[str, Any]]], provenance_meta: Dict[str, Any]) -> None:
        """Executes batch database operations to populate the target graph."""
        raise NotImplementedError