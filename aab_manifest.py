"""Read the compiled XML subset of Android's AAPT2 Resources.proto.

Field numbers follow platform/frameworks/base/tools/aapt2/Resources.proto.
Unrelated resource tables are never decoded.
"""

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from lxml import etree

ANDROID = "http://schemas.android.com/apk/res/android"


def xml_type():
    file = descriptor_pb2.FileDescriptorProto(name="manifest.proto", syntax="proto2")
    field = descriptor_pb2.FieldDescriptorProto
    schema = {
        "Node": [(1, "element", "Element"), (2, "text", field.TYPE_STRING)],
        "Element": [
            (2, "uri", field.TYPE_STRING),
            (3, "name", field.TYPE_STRING),
            (4, "attrs", "Attr"),
            (5, "children", "Node"),
        ],
        "Attr": [
            (1, "uri", field.TYPE_STRING),
            (2, "name", field.TYPE_STRING),
            (3, "value", field.TYPE_STRING),
            (6, "item", "Item"),
        ],
        "Item": [
            (1, "ref", "Ref"),
            (2, "string", "String"),
            (3, "raw", "String"),
            (7, "prim", "Primitive"),
        ],
        "String": [(1, "value", field.TYPE_STRING)],
        "Ref": [(2, "id", field.TYPE_UINT32), (3, "name", field.TYPE_STRING)],
        "Primitive": [
            (6, "decimal", field.TYPE_INT32),
            (7, "hex", field.TYPE_UINT32),
            (8, "boolean", field.TYPE_BOOL),
        ],
    }
    for name, fields in schema.items():
        msg = file.message_type.add(name=name)
        for number, key, kind in fields:
            attr = msg.field.add(
                number=number,
                name=key,
                label=field.LABEL_REPEATED
                if key in ("attrs", "children")
                else field.LABEL_OPTIONAL,
            )
            if isinstance(kind, str):
                attr.type = field.TYPE_MESSAGE
                attr.type_name = "." + kind
            else:
                attr.type = kind
    pool = descriptor_pool.DescriptorPool()
    pool.Add(file)
    return message_factory.GetMessageClass(pool.FindMessageTypeByName("Node"))


XmlNode = xml_type()


def value(attr):
    if attr.value:
        return attr.value
    item = attr.item
    if item.HasField("ref"):
        return "@" + (item.ref.name or f"0x{item.ref.id:08x}")
    for key in ("decimal", "hex", "boolean"):
        if item.prim.HasField(key):
            return str(getattr(item.prim, key)).lower()
    return item.string.value or item.raw.value


def decode(raw):
    def build(element, depth):
        if depth > 48 or not element.name:
            raise ValueError("Invalid bundle manifest")
        node = etree.Element(
            etree.QName(element.uri or None, element.name),
            nsmap={"android": ANDROID} if depth == 0 else None,
        )
        for attr in element.attrs:
            node.set(etree.QName(attr.uri or None, attr.name), value(attr))
        for child in element.children:
            if child.HasField("element"):
                node.append(build(child.element, depth + 1))
            elif child.text:
                node.text = child.text
        return node

    return build(XmlNode.FromString(raw).element, 0)
