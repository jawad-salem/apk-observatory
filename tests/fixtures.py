"""Generate a code-free test APK without an Android SDK or external files."""

from io import BytesIO
from struct import pack
from zipfile import ZipFile


def sample_apk(split=None, package_name="org.example.fixture"):
    """Encode <manifest package="org.example.fixture"><application/></manifest> as AXML."""
    names = ["manifest", "package", package_name, "application"]
    if split:
        names.extend(["split", split])
    offsets = []
    pool = bytearray()
    for name in names:
        offsets.append(len(pool))
        pool.extend(pack("<H", len(name)) + name.encode("utf-16-le") + b"\x00\x00")
    pool.extend(bytes(-len(pool) % 4))
    start = 28 + 4 * len(names)
    strings = pack("<HH6I", 1, 28, start + len(pool), len(names), 0, 0, start, 0)
    strings += pack(f"<{len(offsets)}I", *offsets) + pool
    absent = 0xFFFFFFFF

    def element(index, attribute=b""):
        header = pack("<HHIII", 0x102, 16, 36 + len(attribute), 1, absent)
        return (
            header + pack("<II6H", absent, index, 20, 20, len(attribute) // 20, 0, 0, 0) + attribute
        )

    def close(index):
        return pack("<HH5I", 0x103, 16, 24, 1, absent, absent, index)

    package = pack("<IIIHBBI", absent, 1, 2, 8, 0, 3, 2)
    if split:
        package += pack("<IIIHBBI", absent, 4, 5, 8, 0, 3, 5)
    body = strings + element(0, package) + element(3) + close(3) + close(0)
    output = BytesIO()
    with ZipFile(output, "w") as archive:
        archive.writestr("AndroidManifest.xml", pack("<HHI", 3, 8, len(body) + 8) + body)
    return output.getvalue()


def archive(entries):
    output = BytesIO()
    with ZipFile(output, "w") as z:
        for name, raw in entries.items():
            z.writestr(name, raw)
    return output.getvalue()
