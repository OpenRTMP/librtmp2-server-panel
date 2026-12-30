import pytest

import config


@pytest.mark.parametrize(
    "trusted_proxy_ips",
    [
        "0.0.0.0/2,64.0.0.0/2,128.0.0.0/2,192.0.0.0/2",
        "::/2,4000::/2,8000::/2,c000::/2",
    ],
)
def test_rejects_collectively_universal_trusted_proxy_networks(trusted_proxy_ips):
    with pytest.raises(SystemExit) as exc:
        config._parse_trusted_proxy_networks(trusted_proxy_ips)
    assert exc.value.code == 1


def test_accepts_non_universal_proxy_network_union():
    networks = config._parse_trusted_proxy_networks(
        "0.0.0.0/2,64.0.0.0/2,128.0.0.0/2"
    )
    assert len(networks) == 3
