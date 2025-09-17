import * as crypto from 'crypto';

const AUTH_ENDPOINT = "https://sb-auth-and-sign.go.jp/api/realms/main/protocol/openid-connect/auth";
const CLIENT_ID = "5ea84057-db5d-40c0-9864-f363269b0157";

// Base64URLエンコード関数
function base64urlEncode(buffer: Buffer): string {
    return buffer.toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
}

// PKCE code_verifier生成（43-128文字の英数字と-.~）
function generateCodeVerifier(): string {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
    const length = 128; // 最大長を使用
    let result = '';
    const randomBytes = crypto.randomBytes(length);

    for (let i = 0; i < length; i++) {
        result += chars[randomBytes[i] % chars.length];
    }
    return result;
}

// PKCE code_challenge生成（code_verifierのSHA256ハッシュをBase64URLエンコード）
function generateCodeChallenge(codeVerifier: string): string {
    const hash = crypto.createHash('sha256').update(codeVerifier).digest();
    return base64urlEncode(hash);
}

// ランダム文字列生成（state, nonce用）
function generateRandomString(length: number): string {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let result = '';
    const randomBytes = crypto.randomBytes(length);

    for (let i = 0; i < length; i++) {
        result += chars[randomBytes[i] % chars.length];
    }
    return result;
}

export const executeAuthRequest = async (sign_transaction_id: string) => {
    // PKCE パラメータ生成
    const codeVerifier = generateCodeVerifier();
    const codeChallenge = generateCodeChallenge(codeVerifier);

    // セキュリティパラメータ生成
    const state = generateRandomString(32);
    const nonce = generateRandomString(32);

    // クエリパラメータ構築
    const params = new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        scope: 'openid name address birthdate gender sign',
        redirect_uri: 'https://hestia.staging.up-sider.com/ekyc/callback',
        state: state,
        nonce: nonce,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
        sign_transaction_id: sign_transaction_id
    });

    const authUrl = `${AUTH_ENDPOINT}?${params.toString()}`;

    console.log('Generated Parameters:');
    console.log('Code Verifier:', codeVerifier);
    console.log('Code Challenge:', codeChallenge);
    console.log('State:', state);
    console.log('Nonce:', nonce);
    console.log('');
    console.log('ブラウザで以下のURLにアクセスして認証を完了してください:');
    console.log(authUrl);
}