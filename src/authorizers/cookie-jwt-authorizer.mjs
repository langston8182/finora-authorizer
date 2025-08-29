// Lambda Authorizer for HTTP API (payload v2.0)
// - reads access token from Authorization: Bearer ... OR Cookie: finora_at=...
// - verifies against Cognito JWKS
import * as jose from 'jose';

const REGION = process.env.COGNITO_REGION;          // ex: "eu-west-3"
const USER_POOL_ID = process.env.COGNITO_USER_POOL_ID; // ex: "eu-west-3_abc123"
const AUDIENCE = process.env.COGNITO_AUDIENCE;      // client_id (facultatif si tu veux vérifier aud)
const COOKIE_NAME = process.env.COOKIE_NAME || 'finora_at';

const ISSUER = `https://cognito-idp.${REGION}.amazonaws.com/${USER_POOL_ID}`;
const JWKS = jose.createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`));

function getTokenFromEvent(event) {
    const headers = event.headers || {};
    const auth = headers.authorization || headers.Authorization || '';

    // 1) Authorization: Bearer ...
    if (auth.toLowerCase().startsWith('bearer ')) {
        return auth.slice(7).trim();
    }

    // 2) Cookie: finora_at=...
    const cookieHeader =
        (Array.isArray(event.cookies) && event.cookies.join('; ')) ||
        headers.cookie || headers.Cookie || '';

    if (cookieHeader) {
        const pieces = cookieHeader.split(';').map(s => s.trim());
        for (const c of pieces) {
            const [k, ...rest] = c.split('=');
            if (k === COOKIE_NAME) return rest.join('=');
        }
    }
    return null;
}

export const handler = async (event) => {
    try {
        const token = getTokenFromEvent(event);
        if (!token) {
            return { isAuthorized: false, context: { reason: 'missing_token' } };
        }

        // Verify JWT
        const { payload, protectedHeader } = await jose.jwtVerify(token, JWKS, {
            issuer: ISSUER,
            // access_token cognito n’a pas toujours "aud"; si tu veux le vérifier, décommente:
            // audience: AUDIENCE ? [AUDIENCE] : undefined,
        });

        // Optionnel: contrôles métiers
        if (payload.token_use && payload.token_use !== 'access') {
            return { isAuthorized: false, context: { reason: 'not_access_token' } };
        }

        // OK
        return {
            isAuthorized: true,
            context: {
                sub: payload.sub || '',
                scope: payload.scope || '',
                username: payload.username || '',
                // tu peux propager d’autres claims ici
            },
        };
    } catch (e) {
        console.error('Authorizer error:', e);
        return { isAuthorized: false, context: { reason: 'jwt_invalid' } };
    }
};