import re


def is_authentication_endpoint(path: str) -> bool:
    return bool(re.search(r"/(?:auth|authentication)(?:/|$)", path.lower()))
