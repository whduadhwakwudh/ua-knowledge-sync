import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import type { SanitizedDevice, TokenStore } from './token-store.js'

declare module 'fastify' {
  interface FastifyRequest {
    /**
     * Sanitized device identity attached by the bearer-auth hook when the
     * presented token verifies. `null` on public routes or failed auth.
     */
    device: SanitizedDevice | null
  }
}

export type BearerAuthOptions = {
  tokenStore: TokenStore
  /**
   * Optional registration callback invoked inside the plugin's encapsulation
   * context, i.e. AFTER the auth hook and `device` decoration exist. Routes
   * registered here are the ones protected by this plugin — this is how a
   * plain (non fastify-plugin-wrapped) plugin covers routes registered via
   * `app.register`, without needing the fastify-plugin dependency.
   */
  register?: (app: FastifyInstance) => void | Promise<void>
}

/**
 * Bearer-auth plugin. Reads `Authorization: Bearer <token>`, verifies the
 * candidate against the token store and attaches the sanitized device to
 * `request.device`. Absent/invalid/revoked tokens get a generic 401 with no
 * echo of the presented value.
 *
 * The hook runs at the `onRequest` phase so that a rate-limit plugin
 * registered inside the same context (after this one) already sees
 * `request.device` in its keyGenerator.
 */
export function bearerAuthPlugin(options: BearerAuthOptions) {
  return async function bearerAuth(app: FastifyInstance): Promise<void> {
    app.decorateRequest('device', null)
    app.addHook('onRequest', async (request: FastifyRequest, reply: FastifyReply) => {
      const header = request.headers.authorization
      if (typeof header !== 'string') {
        return reply.code(401).send({ error: 'unauthorized' })
      }
      const parts = header.split(' ')
      const [scheme, token, ...rest] = parts
      if (scheme !== 'Bearer' || typeof token !== 'string' || token.length === 0 || rest.length > 0) {
        return reply.code(401).send({ error: 'unauthorized' })
      }
      const device = await options.tokenStore.verify(token)
      if (!device) {
        return reply.code(401).send({ error: 'unauthorized' })
      }
      request.device = device
      return undefined
    })
    if (options.register) {
      await options.register(app)
    }
  }
}