import { Injectable, Logger } from '@nestjs/common';

import { createHmac, timingSafeEqual } from 'crypto';

import { type Request } from 'express';
import { type Client, generators, Issuer } from 'openid-client';
import { type APP_LOCALES } from 'twenty-shared/translations';
import { isDefined } from 'twenty-shared/utils';

import {
  AuthException,
  AuthExceptionCode,
} from 'src/engine/core-modules/auth/auth.exception';
import { type SocialSsoSignInUpActionType } from 'src/engine/core-modules/auth/types/sign-in-up.type';
import { TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';

// Server-wide OpenID Connect login (authorization code flow with PKCE).
// The provider is set by environment for the whole server, so it suits one
// identity service in front of every workspace. The per-request state lives
// in a short-lived signed cookie, which keeps the flow free of server sessions.

export const OPEN_ID_LOGIN_COOKIE_NAME = 'open-id-login';
export const OPEN_ID_LOGIN_COOKIE_MAX_AGE_SECONDS = 600;

const OPEN_ID_LOGIN_SCOPE = 'openid email profile';

export type OpenIdLoginPassthrough = {
  workspaceId?: string;
  workspaceInviteHash?: string;
  action?: SocialSsoSignInUpActionType;
  locale?: keyof typeof APP_LOCALES | null;
  returnToPath?: string;
};

type OpenIdLoginPendingRequest = {
  state: string;
  nonce: string;
  codeVerifier: string;
  expiresAt: number;
  passthrough: OpenIdLoginPassthrough;
};

export type OpenIdLoginUser = OpenIdLoginPassthrough & {
  email: string;
  firstName?: string | null;
  lastName?: string | null;
  picture: string | null;
  action: SocialSsoSignInUpActionType;
};

@Injectable()
export class OpenIdLoginService {
  private readonly logger = new Logger(OpenIdLoginService.name);
  private clientPromise: Promise<Client> | null = null;

  constructor(private readonly twentyConfigService: TwentyConfigService) {}

  isEnabled(): boolean {
    return this.twentyConfigService.get('AUTH_OPEN_ID_ENABLED') === true;
  }

  async start(
    passthrough: OpenIdLoginPassthrough,
  ): Promise<{ authorizationUrl: string; cookieValue: string }> {
    const client = await this.getClient();
    const pendingRequest: OpenIdLoginPendingRequest = {
      state: generators.state(),
      nonce: generators.nonce(),
      codeVerifier: generators.codeVerifier(),
      expiresAt: Date.now() + OPEN_ID_LOGIN_COOKIE_MAX_AGE_SECONDS * 1000,
      passthrough,
    };

    const authorizationUrl = client.authorizationUrl({
      scope: OPEN_ID_LOGIN_SCOPE,
      state: pendingRequest.state,
      nonce: pendingRequest.nonce,
      code_challenge: generators.codeChallenge(pendingRequest.codeVerifier),
      code_challenge_method: 'S256',
    });

    return { authorizationUrl, cookieValue: this.seal(pendingRequest) };
  }

  async finish(
    request: Request,
    cookieValue: string | undefined,
  ): Promise<OpenIdLoginUser> {
    const pendingRequest = this.unseal(cookieValue);

    if (!isDefined(pendingRequest) || pendingRequest.expiresAt < Date.now()) {
      throw new AuthException(
        'OpenID login request is missing or expired',
        AuthExceptionCode.INVALID_INPUT,
      );
    }

    const client = await this.getClient();
    const tokenSet = await client
      .callback(
        this.twentyConfigService.get('AUTH_OPEN_ID_CALLBACK_URL'),
        client.callbackParams(request),
        {
          state: pendingRequest.state,
          nonce: pendingRequest.nonce,
          code_verifier: pendingRequest.codeVerifier,
        },
      )
      .catch((error: Error) => {
        // openid-client errors hold the raw HTTP response, which must not reach the client.
        this.logger.error(`OpenID code exchange failed: ${error.message}`);
        throw new AuthException(
          'The identity provider rejected the sign-in',
          AuthExceptionCode.OAUTH_ACCESS_DENIED,
        );
      });
    const claims = tokenSet.claims();

    // Some providers send the claim as the string "true".
    const isEmailVerified =
      claims.email_verified === true ||
      (claims.email_verified as unknown) === 'true';

    if (!isDefined(claims.email) || !isEmailVerified) {
      throw new AuthException(
        'The identity provider did not return a verified email address',
        AuthExceptionCode.EMAIL_NOT_VERIFIED,
      );
    }

    return {
      ...pendingRequest.passthrough,
      email: claims.email,
      firstName: claims.given_name,
      lastName: claims.family_name,
      picture: claims.picture ?? null,
      action: pendingRequest.passthrough.action ?? 'list-available-workspaces',
    };
  }

  private getClient(): Promise<Client> {
    if (!this.isEnabled()) {
      throw new AuthException(
        'OpenID login is not enabled',
        AuthExceptionCode.OAUTH_ACCESS_DENIED,
      );
    }

    // A failed discovery must not be cached, or one outage would disable login until restart.
    this.clientPromise ??= this.discoverClient().catch((error) => {
      this.clientPromise = null;
      throw error;
    });

    return this.clientPromise;
  }

  private async discoverClient(): Promise<Client> {
    const issuer = await Issuer.discover(
      this.twentyConfigService.get('AUTH_OPEN_ID_ISSUER_URL'),
    );

    return new issuer.Client({
      client_id: this.twentyConfigService.get('AUTH_OPEN_ID_CLIENT_ID'),
      client_secret: this.twentyConfigService.get('AUTH_OPEN_ID_CLIENT_SECRET'),
      redirect_uris: [this.twentyConfigService.get('AUTH_OPEN_ID_CALLBACK_URL')],
      response_types: ['code'],
    });
  }

  private sign(payload: string): string {
    return createHmac('sha256', this.twentyConfigService.get('APP_SECRET'))
      .update(`open-id-login:${payload}`)
      .digest('base64url');
  }

  private seal(pendingRequest: OpenIdLoginPendingRequest): string {
    const payload = Buffer.from(JSON.stringify(pendingRequest)).toString(
      'base64url',
    );

    return `${payload}.${this.sign(payload)}`;
  }

  private unseal(
    cookieValue: string | undefined,
  ): OpenIdLoginPendingRequest | null {
    const [payload, signature] = (cookieValue ?? '').split('.');

    if (!isDefined(payload) || !isDefined(signature)) {
      return null;
    }

    const expected = Buffer.from(this.sign(payload));
    const given = Buffer.from(signature);

    if (expected.length !== given.length || !timingSafeEqual(expected, given)) {
      return null;
    }

    return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  }
}
