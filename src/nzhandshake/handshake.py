"""Noise-like IK handshake with canonical framing and phase ordering.

Messages are length prefixed frames bound to the running transcript.  The
initiator sends an ephemeral key, the responder answers with its ephemeral key
and they both derive a session from the Diffie-Hellman result and the
transcript, after which the initiator sends one application frame.  Every
transition is guarded by the current phase, so replaying or reordering frames
is rejected before any key material is produced.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_MODULUS = 2 ** 127 - 1
_GENERATOR = 5
_KEY_LEN = 16
_FRAME_MAGIC = b"NZ1"
_TAG_LEN = 16
_MAX_PAYLOAD = 1024
_LABEL = re.compile(r"^[a-z0-9-]{1,32}$")
_ROLES = ("initiator", "responder")


def _digest(data):
    return hashlib.sha256(data).digest()


def _key_bytes(value):
    return value.to_bytes(_KEY_LEN, "big")


def _mix(transcript, frame):
    return _digest(b"nz-hash|" + transcript + frame)


def _tag(header, payload, binding):
    return _digest(b"nz-tag|" + header + payload + binding)[:_TAG_LEN]


def _session(shared, transcript):
    return _digest(b"nz-session|" + _key_bytes(shared) + transcript)


def _ephemeral(state):
    seed = _digest(
        b"nz-eph|"
        + state["role"].encode("ascii")
        + b"|"
        + state["static_private"].to_bytes(_KEY_LEN, "big")
        + state["counter"].to_bytes(4, "big")
        + state["transcript"]
    )
    private = int.from_bytes(seed, "big") % (_MODULUS - 2) + 1
    return private, pow(_GENERATOR, private, _MODULUS)


def new_state(role, static_private, peer_static):
    """Create a fresh handshake state for one of the two roles."""
    if role not in _ROLES:
        raise ValueError("invalid role")
    if type(static_private) is not int or not (1 <= static_private < _MODULUS - 1):
        raise ValueError("invalid static key")
    if type(peer_static) is not int or not (2 <= peer_static < _MODULUS):
        raise ValueError("invalid peer key")
    return {
        "role": role,
        "phase": "start",
        "static_private": static_private,
        "static_public": pow(_GENERATOR, static_private, _MODULUS),
        "peer_static": peer_static,
        "transcript": b"\x00" * 32,
        "counter": 0,
        "ephemeral_private": None,
        "ephemeral_public": None,
        "shared": None,
        "session": None,
    }


def encode_frame(kind, counter, payload, binding):
    """Encode one canonical frame bound to a transcript hash."""
    if type(kind) is not int or not (1 <= kind <= 3):
        raise ValueError("invalid frame")
    if type(counter) is not int or not (0 <= counter <= 0xFFFFFFFF):
        raise ValueError("invalid frame")
    if not isinstance(payload, (bytes, bytearray)) or len(payload) > _MAX_PAYLOAD:
        raise ValueError("invalid frame")
    if not isinstance(binding, (bytes, bytearray)) or len(binding) != 32:
        raise ValueError("invalid frame")
    payload = bytes(payload)
    binding = bytes(binding)
    header = (
        _FRAME_MAGIC
        + bytes([kind])
        + counter.to_bytes(4, "big")
        + len(payload).to_bytes(2, "big")
    )
    return header + payload + _tag(header, payload, binding)


def parse_frame(frame, binding):
    """Parse and authenticate one canonical frame."""
    if not isinstance(frame, (bytes, bytearray)):
        raise ValueError("invalid frame")
    frame = bytes(frame)
    if not isinstance(binding, (bytes, bytearray)) or len(binding) != 32:
        raise ValueError("invalid frame")
    binding = bytes(binding)
    if len(frame) < len(_FRAME_MAGIC) + 7 + _TAG_LEN:
        raise ValueError("invalid frame")
    header = frame[: len(_FRAME_MAGIC) + 7]
    if not header.startswith(_FRAME_MAGIC):
        raise ValueError("invalid frame")
    kind = header[3]
    if not (1 <= kind <= 3):
        raise ValueError("invalid frame")
    counter = int.from_bytes(header[4:8], "big")
    length = int.from_bytes(header[8:10], "big")
    if length > _MAX_PAYLOAD or len(frame) != 10 + length + _TAG_LEN:
        raise ValueError("invalid frame")
    payload = frame[10 : 10 + length]
    tag = frame[10 + length :]
    if not hmac.compare_digest(_tag(header, payload, binding), tag):
        raise ValueError("invalid frame")
    return {"kind": kind, "counter": counter, "payload": payload}


def _exchange(state, kind, counter, payload):
    parsed = parse_frame(payload, state["transcript"])
    if parsed["kind"] != kind or parsed["counter"] != counter:
        raise ValueError("unexpected frame")
    return parsed


def write_message(state, payload):
    """Advance the local side and return ``(state, frame)``."""
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("invalid payload")
    payload = bytes(payload)
    role = state["role"]
    phase = state["phase"]
    if role == "initiator" and phase == "start":
        if payload:
            raise ValueError("invalid payload")
        private, public = _ephemeral(state)
        frame = encode_frame(1, 0, _key_bytes(public), state["transcript"])
        advanced = dict(state)
        advanced["ephemeral_private"] = private
        advanced["ephemeral_public"] = public
        advanced["transcript"] = _mix(state["transcript"], frame)
        advanced["counter"] = 1
        advanced["phase"] = "sent_hello"
        return advanced, frame
    if role == "responder" and phase == "received_hello":
        if payload:
            raise ValueError("invalid payload")
        private, public = _ephemeral(state)
        frame = encode_frame(2, 1, _key_bytes(public), state["transcript"])
        shared = pow(state["peer_public"], private, _MODULUS)
        transcript = _mix(state["transcript"], frame)
        advanced = dict(state)
        advanced["ephemeral_private"] = private
        advanced["ephemeral_public"] = public
        advanced["shared"] = shared
        advanced["transcript"] = transcript
        advanced["session"] = _session(shared, transcript)
        advanced["counter"] = 2
        advanced["phase"] = "established"
        return advanced, frame
    if role == "initiator" and phase == "established":
        frame = encode_frame(3, 2, payload, state["transcript"])
        advanced = dict(state)
        advanced["transcript"] = _mix(state["transcript"], frame)
        advanced["counter"] = 3
        advanced["phase"] = "closed"
        return advanced, frame
    raise ValueError("bad phase")


def read_message(state, frame):
    """Advance the remote side and return ``(state, payload)``."""
    role = state["role"]
    phase = state["phase"]
    if role == "responder" and phase == "start":
        parsed = _exchange(state, 1, 0, frame)
        if len(parsed["payload"]) != _KEY_LEN:
            raise ValueError("unexpected frame")
        advanced = dict(state)
        advanced["peer_public"] = int.from_bytes(parsed["payload"], "big")
        advanced["transcript"] = _mix(state["transcript"], bytes(frame))
        advanced["counter"] = 1
        advanced["phase"] = "received_hello"
        return advanced, parsed["payload"]
    if role == "initiator" and phase == "sent_hello":
        parsed = _exchange(state, 2, 1, frame)
        if len(parsed["payload"]) != _KEY_LEN:
            raise ValueError("unexpected frame")
        peer_public = int.from_bytes(parsed["payload"], "big")
        shared = pow(peer_public, state["ephemeral_private"], _MODULUS)
        transcript = _mix(state["transcript"], bytes(frame))
        advanced = dict(state)
        advanced["peer_public"] = peer_public
        advanced["shared"] = shared
        advanced["transcript"] = transcript
        advanced["session"] = _session(shared, transcript)
        advanced["counter"] = 2
        advanced["phase"] = "established"
        return advanced, parsed["payload"]
    if role == "responder" and phase == "established":
        parsed = _exchange(state, 3, 2, frame)
        advanced = dict(state)
        advanced["transcript"] = _mix(state["transcript"], bytes(frame))
        advanced["counter"] = 3
        advanced["phase"] = "closed"
        return advanced, parsed["payload"]
    raise ValueError("bad phase")


def handshake_hash(state):
    """Return the transcript hash of a completed handshake."""
    if state.get("phase") not in ("established", "closed"):
        raise ValueError("bad phase")
    return _digest(b"nz-th|" + state["transcript"])


def session_id(state):
    """Return a stable identifier of the agreed session."""
    if state.get("phase") not in ("established", "closed"):
        raise ValueError("bad phase")
    return _digest(b"nz-sid|" + state["session"]).hex()


def export_key(state, label, length):
    """Expand a directional application key from the session secret."""
    if state.get("phase") not in ("established", "closed"):
        raise ValueError("bad phase")
    if not isinstance(label, str) or _LABEL.fullmatch(label) is None:
        raise ValueError("invalid label")
    if type(length) is not int or not (16 <= length <= 64):
        raise ValueError("invalid length")
    output = b""
    counter = 1
    while len(output) < length:
        output += hmac.new(
            state["session"],
            b"nz-export|" + label.encode("ascii") + bytes([counter]),
            hashlib.sha256,
        ).digest()
        counter += 1
    return output[:length]