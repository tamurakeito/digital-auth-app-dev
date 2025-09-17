import { KeyManagementServiceClient } from '@google-cloud/kms';
import * as nodeCrypto from 'crypto';

// KMS設定値
const PROJECT_ID = "upsidr-staging-hestia";
const LOCATION = "global";
const KEYRING = "hestia-ekyc-keyring";
const KEY = "hestia-ekyc-jwt-signer";
const KEY_VERSION = "1";

// OAuth 2.0設定値
const TOKEN_ENDPOINT = "https://sb-auth-and-sign.go.jp/api/realms/main/protocol/openid-connect/token";
const CLIENT_ID = "5ea84057-db5d-40c0-9864-f363269b0157";

function base64url(input: string): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function derToJose(derSig: Buffer, size: number = 32): Buffer {
  let offset = 0;
  if (derSig[offset++] !== 0x30) throw new Error('Invalid DER: no SEQUENCE');
  const seqLen = derSig[offset++];

  if (derSig[offset++] !== 0x02) throw new Error('Invalid DER: no INTEGER (r)');
  let rLen = derSig[offset++];
  let r = derSig.slice(offset, offset + rLen); offset += rLen;

  if (derSig[offset++] !== 0x02) throw new Error('Invalid DER: no INTEGER (s)');
  let sLen = derSig[offset++];
  let s = derSig.slice(offset, offset + sLen);

  while (r.length > 0 && r[0] === 0x00) r = r.slice(1);
  while (s.length > 0 && s[0] === 0x00) s = s.slice(1);

  if (r.length > size || s.length > size) throw new Error('Invalid DER: r/s too long');
  const rPadded = Buffer.concat([Buffer.alloc(size - r.length, 0), r]);
  const sPadded = Buffer.concat([Buffer.alloc(size - s.length, 0), s]);

  return Buffer.concat([rPadded, sPadded]);
}

async function createClientAssertionJWT(): Promise<string> {
  const header = { alg: 'ES256', typ: 'JWT', kid: 'hestia-staging-ekyc-sig-v1' };
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + 3600;

  const payload = {
    iss: CLIENT_ID,
    sub: CLIENT_ID,
    aud: TOKEN_ENDPOINT,
    jti: CLIENT_ID + '-' + Date.now() + '-' + Math.random().toString(36).substring(2, 15),
    iat,
    exp
  };

  const headerB64 = base64url(JSON.stringify(header));
  const payloadB64 = base64url(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;

  const digest = nodeCrypto.createHash('sha256').update(signingInput).digest();

  const client = new KeyManagementServiceClient();
  const name = client.cryptoKeyVersionPath(PROJECT_ID, LOCATION, KEYRING, KEY, KEY_VERSION);

  const [result] = await client.asymmetricSign({
    name,
    digest: { sha256: digest },
  });

  const derSig = result.signature;
  if (!derSig) throw new Error('KMS signature is empty');
  const joseSig = derToJose(Buffer.from(derSig), 32);
  const sigB64 = joseSig.toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');

  return `${signingInput}.${sigB64}`;
}

export const executeTokenEndpoint = async (): Promise<{accessToken: string} | undefined> => {
    const clientAssertion = await createClientAssertionJWT();

    const requestBody = new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: CLIENT_ID,
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: clientAssertion,
        scope: 'openid name address birthdate gender sign'
    });

    try {
        const response = await fetch(TOKEN_ENDPOINT, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: requestBody
        });

        const responseText = await response.text();

        console.log('Status:', response.status);
        console.log('Headers:', Object.fromEntries(response.headers.entries()));
        console.log('Response:', responseText);

        if (response.ok) {
            const tokenData = JSON.parse(responseText);
            // console.log('Access Token:', tokenData.access_token);
            return { accessToken: tokenData.access_token };
        }
    } catch (error) {
        console.error('Error:', error);
        return undefined;
    }
}
