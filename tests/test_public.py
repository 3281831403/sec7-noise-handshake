"""Public contract tests for the Noise-like handshake."""

from __future__ import annotations

import pytest

from nzhandshake import (
    encode_frame,
    export_key,
    handshake_hash,
    new_state,
    parse_frame,
    read_message,
    session_id,
    write_message,
)

MODULUS = 2 ** 127 - 1
INIT_STATIC = 11111
RESP_STATIC = 22222
FRAME_HELLO = bytes.fromhex(
    "4e5a31010000000000103127a5025724ebb0b3d6d0088ce7ab1e5917b41b8facbf7a67a2030e90ab3281"
)
FRAME_REPLY = bytes.fromhex(
    "4e5a3102000000010010209f1afd5ec7365b2ee37dc06ede9ccde578a8519f050f776971e9d318e94fc6"
)
FRAME_FINISH = bytes.fromhex(
    "4e5a310300000002000568656c6c6f71553a068043bd249d2ab86f7ce64911"
)
TRANSCRIPT_HASH = bytes.fromhex(
    "0e372d8e9ee2aa61603b14d68c22b1abf577e7d8e0cce24ccfe097545b97b5b7"
)
SESSION_ID = "a7d542129bc92e75ae6bc0adef759e32074676746bea96e44f42db26ad406407"
APP_KEY = bytes.fromhex(
    "7fdf4c2a9a5fad55fe35bf0c495f554fbfbd9ff01d36722aefe85318f2722cef"
)


def _pair():
    initiator = new_state("initiator", INIT_STATIC, pow(5, RESP_STATIC, MODULUS))
    responder = new_state("responder", RESP_STATIC, pow(5, INIT_STATIC, MODULUS))
    return initiator, responder


def _established():
    initiator, responder = _pair()
    initiator, hello = write_message(initiator, b"")
    responder, _payload = read_message(responder, hello)
    responder, reply = write_message(responder, b"")
    initiator, _payload = read_message(initiator, reply)
    return initiator, responder


def test_public_frame_codec_is_canonical() -> None:
    frame = encode_frame(2, 7, b"abc", bytes(range(32)))
    assert frame.hex() == "4e5a31020000000700036162637b83bed349c28c90a397cefe4473d2a2"
    parsed = parse_frame(frame, bytes(range(32)))
    assert parsed == {"kind": 2, "counter": 7, "payload": b"abc"}
    with pytest.raises(ValueError):
        parse_frame(frame[:-1], bytes(range(32)))
    with pytest.raises(ValueError):
        parse_frame(frame + b"\x00", bytes(range(32)))
    with pytest.raises(ValueError):
        parse_frame(frame, bytes(32))
    with pytest.raises(ValueError):
        parse_frame(b"NZ2" + frame[3:], bytes(range(32)))


def test_public_three_message_handshake() -> None:
    initiator, responder = _pair()
    initiator, hello = write_message(initiator, b"")
    assert hello == FRAME_HELLO
    responder, payload = read_message(responder, hello)
    assert payload == hello[10:26]
    assert responder["phase"] == "received_hello"
    responder, reply = write_message(responder, b"")
    assert reply == FRAME_REPLY
    initiator, _payload = read_message(initiator, reply)
    assert initiator["phase"] == responder["phase"] == "established"
    initiator, finish = write_message(initiator, b"hello")
    assert finish == FRAME_FINISH
    responder, payload = read_message(responder, finish)
    assert payload == b"hello"
    assert responder["phase"] == "closed"


def test_public_transcript_and_session_agree() -> None:
    initiator, responder = _established()
    assert handshake_hash(initiator) == handshake_hash(responder) == TRANSCRIPT_HASH
    assert session_id(initiator) == session_id(responder) == SESSION_ID
    with pytest.raises(ValueError):
        handshake_hash(new_state("initiator", INIT_STATIC, 12345))


def test_public_exported_keys_are_directional() -> None:
    initiator, responder = _established()
    assert export_key(initiator, "app", 32) == export_key(responder, "app", 32) == APP_KEY
    assert len(export_key(initiator, "app", 16)) == 16
    assert len(export_key(initiator, "app", 64)) == 64
    assert export_key(initiator, "app", 16) != export_key(initiator, "admin", 16)
    with pytest.raises(ValueError):
        export_key(initiator, "app", 0)
    with pytest.raises(ValueError):
        export_key(initiator, "app", 15)


def test_public_phase_order_is_strict() -> None:
    initiator, responder = _pair()
    with pytest.raises(ValueError):
        write_message(responder, b"")
    with pytest.raises(ValueError):
        write_message(initiator, b"payload")
    with pytest.raises(ValueError):
        read_message(initiator, b"")
    initiator, hello = write_message(initiator, b"")
    responder, _payload = read_message(responder, hello)
    with pytest.raises(ValueError):
        read_message(responder, hello)
    with pytest.raises(ValueError):
        write_message(initiator, b"")