"""Read pinned ISCX features and McNdroid benign cohorts for the botnet model."""

import hashlib
import json
import re
from collections import defaultdict
from http.client import IncompleteRead
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import NamedTuple
from urllib.request import urlopen
from zipfile import ZipFile

import numpy as np
from scipy import sparse

MC_REVISION = "62894b773d427e9727e4552824f7a8c75361b962"
MC_BASE = f"https://huggingface.co/datasets/IQSeC-Lab/McNdroid/resolve/{MC_REVISION}/"
MC_CACHE = Path(__file__).resolve().parents[1] / "instance" / "mcndroid" / MC_REVISION
SPLITS = ("train", "test")

MC = MC_CACHE / "data_feature/processed_data/init_2013"
YEARS = (2024, 2025)


class Cohort(NamedTuple):
    rows: sparse.csr_matrix
    labels: np.ndarray
    years: np.ndarray
    hashes: np.ndarray


def fetch(path, url, expected):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() == expected:
                return
    with NamedTemporaryFile(dir=path.parent, delete=False) as staging:
        temp = Path(staging.name)
    try:
        for attempt in range(3):
            try:
                digest = hashlib.sha256()
                with urlopen(url, timeout=120) as response, temp.open("wb") as out:
                    while chunk := response.read(1024**2):
                        digest.update(chunk)
                        out.write(chunk)
                if digest.hexdigest() != expected:
                    raise ValueError(f"Incorrect digest for {path.name}")
                break
            except (OSError, IncompleteRead, ValueError):
                if attempt == 2:
                    raise
        temp.replace(path)
        print(f"Verified {path.name}", flush=True)
    finally:
        temp.unlink(missing_ok=True)


def mc_names():
    vocab = json.loads((MC / "2013/vocab.json").read_text(encoding="utf-8"))["vocab"]
    selected = json.loads((MC / "2013/selector_meta.json").read_text())["indices"]
    order = {index: i for i, index in enumerate(selected)}
    names = [None] * len(selected)
    for name, index in vocab.items():
        if index in order:
            names[order[index]] = name
    if None in names or len(set(names)) != len(names):
        raise ValueError("Invalid McNdroid selector")
    return names


def hashes(path, size):
    # The pinned archives store each SHA once as literal text in an object array.
    # Read only those bytes. Never unpickle the downloaded object arrays.
    with ZipFile(path) as archive:
        keys = re.findall(rb"[0-9a-fA-F]{64}", archive.read("hash.npy"))
    keys = [key.lower() for key in keys]
    if len(keys) != size or len(set(keys)) != size:
        raise ValueError(f"Unexpected SHA-256 metadata in {path}")
    return keys


def read_block(year, split):
    path = MC / str(year) / f"{split}_meta.npz"
    matrix = MC / str(year) / f"{split}_X.npz"
    with np.load(path, allow_pickle=False) as meta:
        labels = meta["y"]
    rows = sparse.load_npz(matrix).tocsr().astype(np.float32)
    if rows.shape[0] != len(labels) or not np.isin(labels, [0, 1]).all():
        raise ValueError(f"Invalid binary labels in {path}")
    rows.sum_duplicates()
    rows.eliminate_zeros()
    rows.data.fill(1)
    rows.sort_indices()
    return rows, labels.astype(np.uint8), hashes(path, len(labels))


ROOT = Path("gml_feature/processed_data/init_2013")
STATS = (
    "num_nodes",
    "num_edges",
    "num_sensitive_apis",
    "num_sensitive_edges",
    "ratio_sensitive_nodes",
    "ratio_sensitive_edges",
)


def graph_files(years):
    """Verify the pinned archives before opening. Stream large matrices to disk."""
    manifest = json.loads(Path(__file__).with_name("graph_files.json").read_text())
    for remote, expected in manifest.items():
        if int(Path(remote).parent.name) not in (2013, *years):
            continue
        fetch(MC_CACHE / remote, MC_BASE + remote, expected)
    vocab = (MC_CACHE / ROOT / "2013/vocabulary.txt").read_text(encoding="utf-8").splitlines()
    if len(vocab) != 2787 or len(set(vocab)) != len(vocab):
        raise ValueError("Unexpected graph vocabulary")
    return vocab


def read_graph(path, count):
    """Read numeric blocks without unpickling object arrays or inflating a whole year."""
    with ZipFile(path) as archive, archive.open("X.npy") as stream:
        if np.lib.format.read_magic(stream) != (1, 0):
            raise ValueError("Unexpected graph matrix version")
        shape, fortran, dtype = np.lib.format.read_array_header_1_0(stream)
        if shape != (count, 2793) or fortran or dtype != np.dtype("<f4"):
            raise ValueError("Unexpected graph matrix schema")
        for start in range(0, count, 2048):
            size = min(count - start, 2048)
            data = stream.read(size * shape[1] * dtype.itemsize)
            x = np.frombuffer(data, dtype).reshape(size, shape[1])
            stats, flags = x[:, :6], x[:, 6:]
            if not np.isfinite(stats).all() or not ((flags == 0) | (flags == 1)).all():
                raise ValueError("Invalid graph features")
            yield start, stats, np.packbits(flags.astype(np.uint8), axis=1)


def graph_rows(parts, years):
    vocab = graph_files(years)
    # Matrix order can differ between modalities. Join by APK, checking year and label.
    index = {}
    stats = {}
    packed = {}
    for tag, block in parts.items():
        n = len(block.labels)
        stats[tag] = np.empty((n, 6), dtype=np.float32)
        packed[tag] = np.empty((n, (len(vocab) + 7) // 8), dtype=np.uint8)
        for i, key in enumerate(block.hashes):
            index[key] = (tag, i)
    for year in years:
        folder = MC_CACHE / ROOT / str(year)
        meta = json.loads((folder / "meta.json").read_text())
        if tuple(meta["numeric_features"]) != STATS or meta["vocab_size"] != len(vocab):
            raise ValueError("Graph column order changed")
        for split in SPLITS:
            path = folder / f"{split}_X_y.npz"
            with np.load(path, allow_pickle=False) as data:
                y = data["y"]
            keys = hashes(path, len(y))
            for start, values, bits in read_graph(path, len(y)):
                destinations = defaultdict(list)
                for j in range(len(values)):
                    tag, i = index.pop(keys[start + j])
                    block = parts[tag]
                    if block.years[i] != year or block.labels[i] != y[start + j]:
                        raise ValueError("Graph metadata disagrees with static data")
                    destinations[tag].append((i, j))
                for tag, rows in destinations.items():
                    to_row, from_row = np.array(rows).T
                    stats[tag][to_row] = values[from_row]
                    packed[tag][to_row] = bits[from_row]
    if index:
        raise ValueError("Missing graph features")
    return vocab, stats, packed


def sensitive_signatures(vocab):
    path = MC_CACHE / "sensitive_apis.txt"
    fetch(
        path,
        "https://raw.githubusercontent.com/IQSeC-Lab/McNdroid/450f2b2f28d4f9832de37428ddb1e264377ff956/preprocessing/sensitive_apis.txt",
        "9c44486f693ab37b100505e729f03a036208d4495a6674aae3d591485e182c49",
    )
    accepted = set(vocab)
    signatures = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        method = line.partition("(")[0].removeprefix("L").replace(";->", ".").replace("/", ".")
        if method in accepted:
            signatures[line.replace(" ", "")] = method
    if set(signatures.values()) != accepted:
        raise ValueError("Missing sensitive API signatures")
    return signatures


def cohorts():
    files = json.loads(Path(__file__).with_name("mcndroid_files.json").read_text())
    for remote, digest in files.items():
        fetch(MC_CACHE / remote, MC_BASE + remote, digest)
    names = mc_names()
    seen = set()
    parts = {}
    for year in YEARS:
        blocks = []
        for split in SPLITS:
            x, y, keys = read_block(year, split)
            if x.shape[1] != len(names) or seen.intersection(keys):
                raise ValueError("Unexpected McNdroid columns or duplicate APKs")
            seen.update(keys)
            blocks.append((x, y, keys))
        rows, labels, keys = zip(*blocks)
        y = np.concatenate(labels)
        parts[year] = Cohort(
            sparse.vstack(rows, format="csr"), y, np.full(len(y), year), np.concatenate(keys)
        )
    return names, parts
