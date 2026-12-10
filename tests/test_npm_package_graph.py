"""Read-only converter checks using the fields emitted by npm query on an installed tree."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from contrib.npm_package_graph import project
from patchqueue.inputs import InputError


class NpmGraphTests(unittest.TestCase):
    def test_project_keeps_root_reachable_reciprocal_physical_edges(self):
        a, b, orphan = ("node_modules/" + name for name in ("shell", "leaf", "unused"))
        nested = a + "/node_modules/leaf"
        def node(loc, name, incoming, outgoing):
            path = "/app" + ("/" + loc if loc else "")
            return dict(name=name, version="1.0", location=loc, path=path, realpath=path,
                        **{"from": incoming, "to": outgoing, "extra": "omitted-metadata"})
        values = [node("", "project", [], [a, "node_modules/alias", "node_modules/link"]),
                  node(a, "shell", [""], [nested, b]), node(b, "leaf", [orphan], []),
                  node(nested, "leaf", [a], []), node(orphan, "unused", [], [b]),
                  node("node_modules/alias", "different-name", [""], [b]),
                  node("node_modules/link", "link", [""], [])]
        values[-1]["realpath"] = "/app/workspaces/link"
        with TemporaryDirectory() as tmp:
            query = Path(tmp) / "q"
            query.write_text(json.dumps(values))
            result = project(query)
            self.assertEqual(result["target"], "/app/package.json")
            self.assertEqual([n["ID"] for n in result["packages"]], ["/", "/" + a, "/" + nested])
            self.assertEqual(result["packages"][1]["DependsOn"], ["/" + nested])
            self.assertEqual(result["packages"][2]["FilePath"], "/app/" + nested + "/package.json")
            self.assertNotIn("omitted-metadata", json.dumps(result))
            values.append(values[-1])
            query.write_text(json.dumps(values))
            with self.assertRaisesRegex(InputError, "duplicated"):
                project(query)
