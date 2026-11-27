export type JwtCode =
  | 'no_token' | 'malformed_token' | 'algorithm_not_allowed' | 'crit_not_supported' | 'no_kid'
  | 'unknown_key' | 'algorithm_mismatch' | 'bad_signature' | 'wrong_issuer' | 'wrong_audience'
  | 'no_exp' | 'expired' | 'not_yet_valid' | 'no_subject' | 'jwks_unavailable';

export class JwtError extends Error {
  readonly code: JwtCode;
}

export interface Claims { iss: string; sub: string; aud: string | string[]; exp: number; [claim: string]: unknown }

export interface VerifierOptions {
  issuer: string;
  audience: string;
  jwksUri: string;
  algorithms?: Array<'RS256' | 'PS256' | 'ES256'>;
  leewaySeconds?: number;
  minRefreshMs?: number;
  fetch?: (url: string, init?: object) => Promise<{ ok: boolean; status?: number; json(): Promise<unknown> }>;
  now?: () => number;
}

export function createVerifier(o: VerifierOptions): { verify(token: unknown): Promise<Claims> };
export function authenticate(
  verifier: { verify(token: unknown): Promise<Claims> },
  req: { headers: Record<string, string | string[] | undefined>; method?: string; url?: string },
  res: { writeHead(code: number, headers: object): unknown; end(body: string): unknown },
  log?: (line: string) => void,
): Promise<Claims | null>;
