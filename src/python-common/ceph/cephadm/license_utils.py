# helper functions for cephadm dealing with IBM license acceptance -------------

import hashlib
import json

from ceph.utils import datetime_now


def _license_hash(license_text: str) -> str:
    return hashlib.md5(
        str(license_text).encode('utf-8'),
        usedforsecurity=False,
    ).hexdigest()

def get_license_acceptance_key_value_entry_name(ceph_version: str, license_text: str) -> str:
    return f'{ceph_version.replace(" ", "_")}_license_{_license_hash(license_text)}'


def generate_license_acceptance_key_value_entry(
    ceph_version: str,
    license_text: str,
    image_digest: str
) -> str:
    return json.dumps({
        'ceph_version': ceph_version,
        'image_id': image_digest,
        'accept_time': str(datetime_now()),
        'license_hash': _license_hash(license_text)
    })
