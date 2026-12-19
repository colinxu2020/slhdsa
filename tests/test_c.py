from pathlib import Path

from pytest import mark, raises

from slhdsa import SecretKey, PublicKey, sha2_128s


def test1():
    sec = SecretKey.from_pkcs('tests/fixtures/test_c_sec.bin')
    with raises(ValueError):
        SecretKey.from_pkcs('tests/fixtures/test_c_pub.bin')
    with raises(ValueError):
        PublicKey.from_pkcs('tests/fixtures/test_c_sec.bin')
    pub = PublicKey.from_pkcs('tests/fixtures/test_c_pub.bin')
    assert sec.pubkey == pub
    msg = open('tests/fixtures/test_c_msg.bin', 'rb').read()
    sig = open('tests/fixtures/test_c_sig.bin', 'rb').read()
    assert pub.verify_pure(msg, sig)


@mark.parametrize('key_type, fixture', [
    (PublicKey, 'test_c_pub.bin'),
    (SecretKey, 'test_c_sec.bin'),
])
def test_pkcs_without_final_newline(tmp_path, key_type, fixture):
    source = Path('tests/fixtures') / fixture
    path = tmp_path / 'key.pem'
    path.write_bytes(source.read_bytes().rstrip(b'\r\n'))
    assert key_type.from_pkcs(str(path)) == key_type.from_pkcs(str(source))


@mark.parametrize('key_type', [PublicKey, SecretKey])
@mark.parametrize('contents', [b'', b'\r\n\r\n'])
def test_empty_pkcs(tmp_path, key_type, contents):
    path = tmp_path / 'empty.pem'
    path.write_bytes(contents)
    with raises(ValueError, match='Invalid PKCS Key'):
        key_type.from_pkcs(str(path))
