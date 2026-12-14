"""Bounded YAML data parsing with source locations and no aliases or duplicate keys."""

import yaml


class DataLoader(yaml.BaseLoader):
    MAX_NODES = 20000
    # Keep scalars as strings, including keys such as `on` and version numbers.
    def __init__(self, stream):
        super().__init__(stream)
        self.depth = self.nodes = 0

    def compose_node(self, parent, index):
        self.depth += 1
        self.nodes += 1
        try:
            if self.depth > 64 or self.nodes > self.MAX_NODES or self.check_event(yaml.AliasEvent):
                raise ValueError("YAML exceeds parsing bounds or uses aliases")
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1


def parse_yaml_documents(body, max_documents=2, max_nodes=20000):
    documents = []
    class BoundedLoader(DataLoader):
        MAX_NODES = max_nodes
    for root in yaml.compose_all(body, Loader=BoundedLoader):
        if len(documents) >= max_documents:
            raise ValueError("Too many YAML documents")
        locations = {}

        def convert(node, address=()):
            locations[address] = node.start_mark.line + 1
            if isinstance(node, yaml.ScalarNode):
                return node.value
            if isinstance(node, yaml.SequenceNode):
                return [convert(child, address + (i,)) for i, child in enumerate(node.value)]
            if isinstance(node, yaml.MappingNode):
                result = {}
                for key, value in node.value:
                    if not isinstance(key, yaml.ScalarNode) or key.value in result:
                        raise ValueError("Duplicate or complex YAML key")
                    result[key.value] = convert(value, address + (key.value,))
                return result
            raise ValueError("Unsupported YAML node")

        value = convert(root) if root else None
        if not isinstance(value, dict):
            raise ValueError("YAML document must be a mapping")
        documents.append((value, locations))
    if not documents:
        raise ValueError("Missing YAML document")
    return documents


def parse_yaml_mapping(body, max_nodes=20000):
    return parse_yaml_documents(body, max_documents=1, max_nodes=max_nodes)[0]
