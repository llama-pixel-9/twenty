import { Controller, Get, Req, Res, UseFilters, UseGuards } from '@nestjs/common';

import { Request, Response } from 'express';
import { type APP_LOCALES } from 'twenty-shared/translations';
import { ApiPath } from 'twenty-shared/types';

import { AuthOAuthExceptionFilter } from 'src/engine/core-modules/auth/filters/auth-oauth-exception.filter';
import { AuthRestApiExceptionFilter } from 'src/engine/core-modules/auth/filters/auth-rest-api-exception.filter';
import { AuthService } from 'src/engine/core-modules/auth/services/auth.service';
import {
  OPEN_ID_LOGIN_COOKIE_MAX_AGE_SECONDS,
  OPEN_ID_LOGIN_COOKIE_NAME,
  OpenIdLoginService,
} from 'src/engine/core-modules/auth/services/open-id-login.service';
import { type SocialSsoSignInUpActionType } from 'src/engine/core-modules/auth/types/sign-in-up.type';
import { AuthProviderEnum } from 'src/engine/core-modules/workspace/types/workspace.type';
import { NoPermissionGuard } from 'src/engine/guards/no-permission.guard';
import { PublicEndpointGuard } from 'src/engine/guards/public-endpoint.guard';

const OPEN_ID_AUTH_PATH = `${ApiPath.Auth}/open-id`;

const queryString = (value: unknown): string | undefined =>
  typeof value === 'string' && value !== '' ? value : undefined;

const readCookie = (request: Request, name: string): string | undefined =>
  (request.headers.cookie ?? '')
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${name}=`))
    ?.slice(name.length + 1);

@Controller(OPEN_ID_AUTH_PATH)
@UseFilters(AuthRestApiExceptionFilter)
export class OpenIdAuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly openIdLoginService: OpenIdLoginService,
  ) {}

  @Get()
  @UseGuards(PublicEndpointGuard, NoPermissionGuard)
  async openIdAuth(@Req() request: Request, @Res() response: Response) {
    const { authorizationUrl, cookieValue } =
      await this.openIdLoginService.start({
        workspaceId: queryString(request.query.workspaceId),
        workspaceInviteHash: queryString(request.query.workspaceInviteHash),
        action: queryString(request.query.action) as
          | SocialSsoSignInUpActionType
          | undefined,
        locale: queryString(request.query.locale) as
          | keyof typeof APP_LOCALES
          | undefined,
        returnToPath: queryString(request.query.returnToPath),
      });

    response.cookie(OPEN_ID_LOGIN_COOKIE_NAME, cookieValue, {
      httpOnly: true,
      // Lax, not Strict: the provider's redirect back is a cross-site navigation.
      sameSite: 'lax',
      secure: request.secure,
      path: `/${OPEN_ID_AUTH_PATH}`,
      maxAge: OPEN_ID_LOGIN_COOKIE_MAX_AGE_SECONDS * 1000,
    });

    return response.redirect(authorizationUrl);
  }

  @Get('redirect')
  @UseGuards(PublicEndpointGuard, NoPermissionGuard)
  @UseFilters(AuthOAuthExceptionFilter)
  async openIdAuthRedirect(@Req() request: Request, @Res() response: Response) {
    const user = await this.openIdLoginService.finish(
      request,
      readCookie(request, OPEN_ID_LOGIN_COOKIE_NAME),
    );

    response.clearCookie(OPEN_ID_LOGIN_COOKIE_NAME, {
      path: `/${OPEN_ID_AUTH_PATH}`,
    });

    return response.redirect(
      await this.authService.signInUpWithSocialSso(
        user,
        AuthProviderEnum.OpenId,
      ),
    );
  }
}
