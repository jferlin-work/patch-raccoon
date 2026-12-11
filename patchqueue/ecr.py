"""Parse private ECR registry hostnames and Docker repository references offline."""

import re

from .inputs import AWS_REGION, DIGEST


REGION = AWS_REGION.pattern
REGISTRIES = (
    re.compile(rf"([0-9]{{12}})\.dkr\.ecr(?:-fips)?\.({REGION})\.amazonaws\.(?:com(?:\.cn)?|eu)"),
    re.compile(rf"([0-9]{{12}})\.dkr-ecr(?:-fips)?\.({REGION})\.on\.(?:aws|amazonwebservices\.(?:com\.cn|eu))"),
)
COMPONENT = r"[a-z0-9]+(?:(?:\.|__?|-+)[a-z0-9]+)*"
REFERENCE = re.compile(rf"(?P<repo>{COMPONENT}(?:/{COMPONENT})*)"
                       rf"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{{0,127}})?(?:@(?P<pin>{DIGEST.pattern}))?")


def registry_host(host):
    # Docker references can specify the default TLS port. DNS names are case-insensitive.
    name = host.removesuffix(":443").removesuffix(".").lower()
    return next((m for pattern in REGISTRIES if (m := pattern.fullmatch(name))), None)
