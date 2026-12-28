"""Read-only operator probe, separate from the web app. Never print provider bodies."""
import argparse
import json
import logging
import ssl

import httpx


_ENDPOINTS = {
    'shop': 'https://1plat.cash/api/shop/info/by-api',
    'methods': 'https://1plat.cash/api/merchant/payments/methods/by-api',
}


def check(shop_id, secret, *, transport):
    with httpx.Client(transport=transport, timeout=10, trust_env=False, follow_redirects=False,
                      headers={'x-shop': shop_id, 'x-secret': secret}) as client:
        for stage, url in _ENDPOINTS.items():
            with client.stream('GET', url) as response:
                info = {'stage': stage, 'http': response.status_code}
                raw = bytearray()
                for chunk in response.iter_bytes():
                    if len(raw) + len(chunk) > 65536:
                        return dict(info, status='invalid_response')
                    raw.extend(chunk)
                try:
                    data = json.loads(raw)
                except (ValueError, RecursionError):
                    data = None
            if response.status_code != 200:
                error = data.get('error') if isinstance(data, dict) else None
                inactive = (response.status_code == 423 and isinstance(error, str)
                            and error.lower().strip(' .!') == 'merchant is not active')
                return dict(info, status='merchant_inactive' if inactive else 'http_error')
            invalid = dict(info, status='invalid_response')
            if not isinstance(data, dict):
                return invalid
            if stage == 'shop':
                shop = data.get('shop')
                if (data.get('success') is not True or not isinstance(shop, dict)
                        or type(shop.get('id')) is not int or str(shop['id']) != shop_id
                        or type(shop.get('status')) is not int):
                    return invalid
                if shop['status'] != 1:
                    return dict(info, status={-1: 'blocked', 0: 'verification_pending'}.get(
                        shop['status'], 'invalid_response'))
                continue
            systems = data.get('systems')
            if type(data.get('success')) is not int or data['success'] != 1 or not isinstance(systems, list):
                return invalid
            methods = []
            for row in systems:
                if (not isinstance(row, dict) or row.get('system_group') not in ('card', 'sbp', 'qr', 'crypto')
                        or type(row.get('min')) is not int or type(row.get('max')) is not int
                        or not 0 < row['min'] <= row['max']):
                    return invalid
                methods.append({key: row[key] for key in ('system_group', 'min', 'max')})
            return {'status': 'active' if methods else 'no_methods', 'methods': methods}
    return {'status': 'incomplete'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shop', required=True)
    args = parser.parse_args()
    if not args.shop.isascii() or not args.shop.isdecimal() or args.shop.startswith('0'):
        parser.error('Invalid store number')
    logging.disable(logging.CRITICAL)
    try:
        import win32cred
        record = win32cred.CredRead('Hermes/1Plat/' + args.shop, win32cred.CRED_TYPE_GENERIC, 0)
        secret = record['CredentialBlob'].decode('utf-16-le')
        if not secret or not secret.isascii() or not secret.isprintable() or secret != secret.strip():
            raise ValueError
    except Exception:
        print('credential_unavailable')
        return 2
    try:
        transport = httpx.HTTPTransport(verify=ssl.create_default_context(), trust_env=False, retries=0)
        result = check(args.shop, secret, transport=transport)
    except (httpx.HTTPError, OSError, ValueError):
        print('transport_error')
        return 2
    print(json.dumps(result))
    return 0 if result['status'] == 'active' else 1


if __name__ == '__main__':
    raise SystemExit(main())
