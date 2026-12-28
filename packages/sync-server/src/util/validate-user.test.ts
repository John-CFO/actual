import type { Request } from 'express';

import { config } from '#load-config';

import { validateAuthHeader } from './validate-user';

function configureTrustedProxies(
  trustedProxies: string[],
  trustedAuthProxies: string[],
) {
  const previousTrustedProxies = config.get('trustedProxies');
  const previousTrustedAuthProxies = config.get('trustedAuthProxies');

  // Tests intentionally override the default tuple with arbitrary proxy lists.
  config.set('trustedProxies', trustedProxies as typeof previousTrustedProxies);
  config.set('trustedAuthProxies', trustedAuthProxies);

  onTestFinished(() => {
    config.set('trustedProxies', previousTrustedProxies);
    config.set('trustedAuthProxies', previousTrustedAuthProxies);
  });
}

function createRequest(remoteAddress: string) {
  return {
    socket: { remoteAddress },
  } as Request;
}

describe('validateAuthHeader', () => {
  it.each([
    ['/80', '::ffff:10.0.0.0/80', '10.0.0.1', true],
    ['/95', '::ffff:10.0.0.0/95', '10.0.0.1', true],
    ['/96', '::ffff:10.0.0.0/96', '10.0.0.1', true],
    ['/97 inside', '::ffff:10.0.0.0/97', '10.0.0.1', true],
    ['/97 outside', '::ffff:10.0.0.0/97', '200.0.0.1', false],
    ['/104 inside', '::ffff:10.0.0.0/104', '10.0.0.1', true],
    ['/104 outside', '::ffff:10.0.0.0/104', '11.0.0.1', false],
    ['/128 exact', '::ffff:10.0.0.1/128', '10.0.0.1', true],
    ['/128 outside', '::ffff:10.0.0.1/128', '10.0.0.2', false],
  ])(
    'matches IPv4 peers against mapped IPv6 subnet (%s)',
    (_, subnet, peer, expected) => {
      configureTrustedProxies([], [subnet]);

      expect(validateAuthHeader(createRequest(peer))).toBe(expected);
    },
  );

  it.each([
    ['/80 inside', '::ffff:10.0.0.0/80', '::1', true],
    ['/80 outside', '::ffff:10.0.0.0/80', '2001:db8::1', false],
    ['/95 outside', '::ffff:10.0.0.0/95', '::fffc:0:0:1', false],
    ['/96', '::ffff:10.0.0.0/96', '::1', false],
    ['/104', '::ffff:10.0.0.0/104', '::1', false],
  ])(
    'matches native IPv6 peers according to mapped subnet boundaries (%s)',
    (_, subnet, peer, expected) => {
      configureTrustedProxies([], [subnet]);

      expect(validateAuthHeader(createRequest(peer))).toBe(expected);
    },
  );

  it('falls back to trustedProxies when trustedAuthProxies is empty', () => {
    configureTrustedProxies(['192.168.1.10/32'], []);

    expect(validateAuthHeader(createRequest('192.168.1.10'))).toBe(true);
  });

  it('supports individual IP addresses in trustedProxies fallback', () => {
    configureTrustedProxies(['192.168.1.10'], []);

    expect(validateAuthHeader(createRequest('192.168.1.10'))).toBe(true);
  });

  it('supports individual IPv6 addresses in trustedProxies fallback', () => {
    configureTrustedProxies(['fd00::1'], []);

    expect(validateAuthHeader(createRequest('fd00::1'))).toBe(true);
  });

  it('supports the loopback subnet', () => {
    configureTrustedProxies(['loopback'], []);
    expect(validateAuthHeader(createRequest('127.0.0.1'))).toBe(true);
  });

  it('rejects invalid IPv4 /0 entries in trustedAuthProxies', () => {
    configureTrustedProxies([], ['999.999.999.999/0']);

    expect(() => validateAuthHeader(createRequest('203.0.113.10'))).toThrow();
  });

  it('rejects invalid IPv6 /0 entries in trustedAuthProxies', () => {
    configureTrustedProxies([], ['invalid::address/0']);

    expect(() => validateAuthHeader(createRequest('2001:db8::1'))).toThrow();
  });

  it('supports the linklocal subnet', () => {
    configureTrustedProxies(['linklocal'], []);
    expect(validateAuthHeader(createRequest('169.254.1.1'))).toBe(true);
  });

  it('supports IPv4 /0 in trustedAuthProxies', () => {
    configureTrustedProxies([], ['0.0.0.0/0']);

    expect(validateAuthHeader(createRequest('203.0.113.10'))).toBe(true);
  });

  it('supports IPv6 /0 in trustedAuthProxies', () => {
    configureTrustedProxies([], ['::/0']);

    expect(validateAuthHeader(createRequest('2001:db8::1'))).toBe(true);
  });

  it('supports IPv4 /0 for arbitrary addresses', () => {
    configureTrustedProxies([], ['0.0.0.0/0']);

    expect(validateAuthHeader(createRequest('10.0.0.1'))).toBe(true);
    expect(validateAuthHeader(createRequest('203.0.113.10'))).toBe(true);
  });

  it('supports IPv6 /0 for arbitrary addresses', () => {
    configureTrustedProxies([], ['::/0']);

    expect(validateAuthHeader(createRequest('2001:db8::1'))).toBe(true);
    expect(validateAuthHeader(createRequest('ffff::1'))).toBe(true);
  });

  it('supports IPv4 subnet masks', () => {
    configureTrustedProxies([], ['192.168.1.0/255.255.255.0']);

    expect(validateAuthHeader(createRequest('192.168.1.10'))).toBe(true);
    expect(validateAuthHeader(createRequest('192.168.2.10'))).toBe(false);
  });

  it('rejects non-contiguous IPv4 subnet masks', () => {
    configureTrustedProxies([], ['192.168.1.0/255.0.255.0']);

    expect(() => validateAuthHeader(createRequest('192.168.1.10'))).toThrow();
  });

  it('matches IPv4-mapped IPv6 candidates against IPv4 proxies', () => {
    configureTrustedProxies([], ['10.0.0.0/8']);

    expect(validateAuthHeader(createRequest('::ffff:10.0.0.1'))).toBe(true);
  });

  it('supports individual IPv4-mapped IPv6 proxy addresses', () => {
    configureTrustedProxies([], ['::ffff:10.0.0.1']);

    expect(validateAuthHeader(createRequest('10.0.0.1'))).toBe(true);
  });

  it('supports the uniquelocal subnet', () => {
    configureTrustedProxies(['uniquelocal'], []);
    expect(validateAuthHeader(createRequest('192.168.1.10'))).toBe(true);
  });

  it('prefers trustedAuthProxies when explicitly configured', () => {
    configureTrustedProxies(['192.168.1.10/32'], ['10.0.0.1/32']);

    expect(validateAuthHeader(createRequest('10.0.0.1'))).toBe(true);

    expect(validateAuthHeader(createRequest('192.168.1.10'))).toBe(false);
  });

  it('falls back to trustedProxies when trustedAuthProxies contains an empty entry', () => {
    configureTrustedProxies(['192.168.1.10'], ['']);

    expect(validateAuthHeader(createRequest('192.168.1.10'))).toBe(true);
  });

  it('falls back to trustedProxies when trustedAuthProxies contains only whitespace', () => {
    configureTrustedProxies(['192.168.1.10'], [' ', '  ']);

    expect(validateAuthHeader(createRequest('192.168.1.10'))).toBe(true);
  });

  it('trims whitespace from trustedAuthProxies entries', () => {
    configureTrustedProxies([], ['  10.0.0.1  ']);

    expect(validateAuthHeader(createRequest('10.0.0.1'))).toBe(true);
  });
});
