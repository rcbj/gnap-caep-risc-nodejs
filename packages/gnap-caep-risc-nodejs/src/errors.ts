/**
 * What kind of failure a {@link GnapError} is. An application usually answers every one of them the
 * same way (the sign-in failed, start again), and logs the code and message for the operator.
 *
 * - `config`: the configuration is incomplete or contradictory.
 * - `discovery`: the grant server, the OpenID issuer, or the transmitter could not be read.
 * - `protocol`: the authorization server answered a GNAP error, or not with the document this client asked for.
 * - `validation`: a check on a callback, a token, or a subject failed (hash, audience, time, origin).
 * - `signature`: a key proof or a token's signature does not verify, or uses an algorithm this client refuses.
 * - `ssf`: the Shared Signals transmitter could not be found, or its stream created or polled.
 * - `cache_key_unavailable`: the cache key provider threw or answered a promise, so a cache could not
 *   be read or written. Nothing was deleted and nothing was accepted; retry once the provider is back.
 */
export type GnapErrorCode = 'config' | 'discovery' | 'protocol' | 'validation' | 'signature' | 'ssf' | 'cache_key_unavailable';

/** A continuation the authorization server returned with an error, usually `too_fast`. */
export interface ErrorContinuation {
  uri: string;
  accessToken: string;
  wait?: number;
}

/** Every failure this module reports is one of these. */
export class GnapError extends Error {
  /** What kind of failure it is. */
  readonly code: GnapErrorCode;
  /** The GNAP `error` code, when the authorization server named one (`user_denied`, `too_fast`, ...). */
  readonly gnapError?: string;
  /** The `context` the grant request was started with, when a finish fails after the browser returns. */
  context?: unknown;
  /**
   * A replacement `continue` from the error body. It carries a token, so it is not enumerable: a
   * logged or inspected error does not print it, and its own `toString` and `util.inspect` are redacted.
   */
  declare readonly continuation?: ErrorContinuation;
  /** The HTTP status that caused it, when a server answered one (401 from a transmitter, for example). */
  readonly status?: number;

  constructor(code: GnapErrorCode, message: string, options: {
    cause?: unknown;
    gnapError?: string;
    context?: unknown;
    continuation?: ErrorContinuation;
    status?: number;
  } = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'GnapError';
    this.code = code;
    if (options.gnapError) this.gnapError = options.gnapError;
    if (options.context !== undefined) this.context = options.context;
    if (options.continuation) {
      const text = 'Continuation [redacted]';
      Object.defineProperty(options.continuation, 'toString', { value: () => text, enumerable: false, configurable: true });
      Object.defineProperty(options.continuation, Symbol.for('nodejs.util.inspect.custom'), { value: () => text, enumerable: false, configurable: true });
      Object.defineProperty(this, 'continuation', { value: options.continuation, enumerable: false, writable: false, configurable: true });
    }
    if (options.status !== undefined) this.status = options.status;
  }
}
