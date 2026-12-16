"""Read optional package relationships and OS support observations from a native Trivy result."""

from collections import defaultdict


def usable(value):
    return (isinstance(value, str) and 0 < len(value) <= 4096
            and not value[0].isspace() and not value[-1].isspace() and value.isprintable())


def label(node):
    result = {"name": node["Name"]}
    if node.get("Version"):
        result["version"] = node["Version"]
    relationship = node.get("Relationship")
    if isinstance(relationship, str) and relationship in ("root", "workspace", "direct", "indirect"):
        result["relationship"] = relationship
    return result


class Dependencies:
    """Resolve graph IDs within one scanner result. Names alone cannot identify a package copy."""

    def __init__(self, packages):
        self.nodes = {}
        self.parents = defaultdict(set)
        for node in packages:
            if isinstance(node, dict) and usable(node.get("ID")):
                key = node["ID"]
                self.nodes[key] = node if key not in self.nodes else None
        for parent, node in self.nodes.items():
            if not node or not usable(node.get("Name")):
                continue
            # Application roots and workspaces can identify a dependency without a release of their own.
            version = node.get("Version")
            if not usable(version) and not (version in (None, "") and node.get("Relationship") in ("root", "workspace")):
                continue
            edges = node.get("DependsOn")
            if isinstance(edges, list):
                for child in edges:
                    if usable(child) and child != parent:
                        self.parents[child].add(parent)
        self.cache = {}

    def evidence(self, vuln, target):
        key = vuln.get("PkgID")
        node = self.nodes.get(key) if usable(key) else None
        if not node or (vuln.get("PkgPath") and node.get("FilePath") and vuln["PkgPath"] != node["FilePath"]):
            return None
        return self.explain(key, vuln.get("PkgName"), vuln.get("InstalledVersion"), target)

    def explain(self, key, name, version, target):
        node = self.nodes.get(key)
        if (not usable(target) or not node or not usable(name) or not usable(version)
                or node.get("Name") != name or node.get("Version") != version):
            return None
        if key not in self.cache:
            result = {"target": target, "package": label(node)}
            # Keep a wide or cyclic graph from producing an unbounded card. A partial search
            # cannot identify every direct dependency to review.
            immediate = self.parents.get(key, ())
            budget = 256
            if len(immediate) <= budget:
                result["parents"] = [label(self.nodes[p]) for p in sorted(immediate)]
            direct, visited = set(), {key}
            pending = [] if node.get("Relationship") in ("root", "workspace") else [key]
            while pending:
                current = pending.pop()
                parents = self.parents.get(current, ())
                budget -= len(parents)
                if budget < 0:
                    result["search_limited"] = True
                    break
                for parent in parents:
                    if parent in visited:
                        continue
                    visited.add(parent)
                    relationship = self.nodes[parent].get("Relationship")
                    if relationship == "direct":
                        direct.add(parent)
                    elif relationship not in ("root", "workspace"):
                        pending.append(parent)
            else:
                result["direct_introducers"] = [label(self.nodes[p]) for p in sorted(direct)]
            self.cache[key] = result
        return self.cache[key]


def os_support(metadata, manager):
    system = metadata.get("OS")
    if (isinstance(system, dict) and system.get("EOSL") is True and usable(manager)
            and system.get("Family") == manager and usable(system.get("Name"))):
        return {"family": manager, "release": system["Name"], "reported_end_of_support": True}
    return None
