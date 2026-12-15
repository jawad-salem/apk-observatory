"""Small fixtures for the McNdroid reader. These tests require no downloads."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import numpy as np
from scipy import sparse

from research.data import STATS, Cohort, graph_rows, read_graph


class GraphTest(unittest.TestCase):
    def test_feature_order_and_bit_padding(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "graph.npz"
            rows = np.zeros((2, 2793), dtype=np.float32)
            rows[:, :6] = [120, 180, 10, 25, 0.08, 0.14]
            rows[0, 6] = 1
            rows[1, -1] = 1
            np.savez(path, X=rows)
            _, stats, bits = next(read_graph(path, 2))
            np.testing.assert_array_equal(stats, rows[:, :6])
            np.testing.assert_array_equal(np.unpackbits(bits, axis=1)[:, :2787], rows[:, 6:])
            rows[1, -1] = 2
            np.savez(path, X=rows)
            with self.assertRaisesRegex(ValueError, "Invalid graph"):
                next(read_graph(path, 2))

    def test_reordered_graphs_and_label_conflicts(self):
        keys = np.array([b"1" * 64, b"2" * 64])
        block = Cohort(
            sparse.eye(2),
            np.array([0, 1]),
            np.array([2025, 2025]),
            keys,
        )
        with (
            TemporaryDirectory() as tmp,
            patch("research.data.MC_CACHE", Path(tmp)),
            patch("research.data.ROOT", Path(".")),
            patch("research.data.graph_files", return_value=list(range(2787))),
            patch("research.data.SPLITS", ("test",)),
        ):
            folder = Path(tmp) / "2025"
            folder.mkdir()
            (folder / "meta.json").write_text(
                json.dumps({"numeric_features": STATS, "vocab_size": 2787})
            )
            rows = np.zeros((2, 2793), dtype=np.float32)
            rows[:, 0] = [10, 20]
            path = folder / "test_X_y.npz"
            np.savez(path, X=rows, y=[1, 0], hash=keys[::-1])
            _, stats, _ = graph_rows({"test": block}, [2025])
            np.testing.assert_array_equal(stats["test"][:, 0], [20, 10])
            np.savez(path, X=rows, y=[0, 1], hash=keys[::-1])
            with self.assertRaisesRegex(ValueError, "disagrees"):
                graph_rows({"test": block}, [2025])
