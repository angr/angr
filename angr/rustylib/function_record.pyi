"""
Edits of serialized function_pb2.Function records without parsing them into messages.
"""

def scan(data: bytes) -> list[tuple[int, int, int, int]]:
    """
    Get (field number, wire type, start, end) of each top-level field of a serialized Function, in stored order.
    The bytes from start to end hold the tag and the value of the field.
    """

def set_bool(data: bytes, number: int, value: bool) -> bytes:
    """
    Get the serialized Function with the bool field `number` set to `value`. A false field is left out. A true field
    goes before the first field with a larger number, so the fields of a canonical record stay in ascending order.
    """
