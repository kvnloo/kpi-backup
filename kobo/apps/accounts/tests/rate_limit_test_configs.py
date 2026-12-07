import base64
from typing import Protocol

from allauth.account.adapter import get_adapter
from django.conf import settings
from django.urls import reverse
from django_digest.test import Client as DigestClient
from oauth2_provider.models import Application
from requests import Response
from rest_framework import status
from rest_framework.authtoken.models import Token

from kobo.apps.accounts.mfa.tests.utils import get_mfa_code_for_user
from kobo.apps.kobo_auth.shortcuts import User
from kobo.apps.openrosa.apps.main.models import UserProfile

PASSWORD = 'a-Sufficiently-Long-Passphrase-42'


# don't use abstract classes since we fill in a lot of required methods with mixins
class BaseRateLimitedTestConfig(Protocol):
    def assert_credential_failure(self, response): ...
    def assert_rate_limited(self, response): ...
    def assert_success(self, response, **kwargs): ...

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response: ...


# General mixins


class HeadlessMixin:
    json_only = True

    def assert_success(self, response, **kwargs):
        assert response.status_code in [status.HTTP_200_OK, status.HTTP_201_CREATED]


class MfaMixin:
    def get_mfa_code(self, username, correct=True):
        mfa_code = get_mfa_code_for_user(User.objects.get(username=username))
        if not correct:
            mfa_code = str(int(mfa_code) + 1)
        return mfa_code


# for endpoints that raise 409s if done twice in a row
class RequiresCleanupMixin:
    requires_cleanup = True


# for mid-session endpoints that check password or mfa code
class RequiresPreLoginMixin:
    requires_pre_login = True


class Returns429Mixin:
    def assert_rate_limited(self, response):
        assert response.status_code == status.HTTP_429_TOO_MANY_REQUESTS


# Endpoint-specific mixins


class AllauthMfaMixin(MfaMixin):
    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ):
        mfa_code = self.get_mfa_code(username, correct=use_correct_credential)
        request_kwargs = {
            'path': reverse(self.url_name),
            'data': {'code': mfa_code},
            'REMOTE_ADDR': ip,
        }
        if isinstance(self, HeadlessMixin):
            request_kwargs['content_type'] = 'application/json'
        return client.post(**request_kwargs)


class AddEmailAddressMixin:
    stateless: bool = False

    def login_with_password(self, client, username, ip, password):
        client.force_login(User.objects.get(username=username))

    def make_request(self, client, username, ip, use_correct_credential=True):
        mfa = isinstance(self, MfaMixin)
        request_data = {
            'email': 'new@example.com',
            'current_password': (
                PASSWORD if (mfa or use_correct_credential) else f'{PASSWORD}bad'
            ),
        }
        if mfa:
            request_data['mfa_code'] = self.get_mfa_code(
                username, correct=use_correct_credential
            )
        request_kwargs = {
            'path': reverse('emailaddress-list'),
            'data': request_data,
            'content_type': 'application/json',
            'REMOTE_ADDR': ip,
        }
        if self.stateless:
            user = User.objects.get(username=username)
            token, _ = Token.objects.get_or_create(user=user)
            request_kwargs['HTTP_AUTHORIZATION'] = f'Token {token.key}'

        return client.post(**request_kwargs)


class ChangePasswordMixin:
    stateless: bool = False

    def login_with_password(self, client, username, ip, password):
        client.force_login(User.objects.get(username=username))

    def make_request(self, client, username, ip, use_correct_credential=True):
        user = User.objects.get(username=username)
        mfa = isinstance(self, MfaMixin)
        request_data = {
            'new_password': PASSWORD,
            'current_password': (
                PASSWORD if (mfa or use_correct_credential) else f'{PASSWORD}bad'
            ),
        }
        if mfa:
            request_data['mfa_code'] = self.get_mfa_code(
                username, correct=use_correct_credential
            )
        request_kwargs = {
            'path': reverse('currentuser-detail'),
            'data': request_data,
            'content_type': 'application/json',
            'REMOTE_ADDR': ip,
        }
        if self.stateless:
            token, _ = Token.objects.get_or_create(user=user)
            request_kwargs['HTTP_AUTHORIZATION'] = f'Token {token.key}'
        return client.patch(**request_kwargs)


class HeadlessLoginMixin(HeadlessMixin):
    def assert_failure(self, response, allauth_error_code):
        assert response.status_code == 400
        assert response.json()['errors'][0]['code'] == allauth_error_code

    def assert_rate_limited(self, response):
        self.assert_failure(response, 'too_many_login_attempts')

    def login_with_password(self, client, username, ip, password):
        return client.post(
            reverse('headless:browser:account:login'),
            data={'username': username, 'password': password},
            REMOTE_ADDR=ip,
            content_type='application/json',
        )


class TemplatedLoginMixin:

    def assert_failure(self, response, field, allauth_error_code):
        form = response.context_data['form']
        assert not form.is_valid()
        errors = form.errors
        error_message = get_adapter().error_messages[allauth_error_code]
        assert errors[field] == [error_message]

    def assert_success(self, response, **kwargs):
        test_case = kwargs.pop('test_case')
        test_case.assertRedirects(
            response=response, expected_url=reverse(settings.LOGIN_REDIRECT_URL)
        )

    def login_with_password(self, client, username, ip, password):
        return client.post(
            reverse('kobo_login'),
            data={'login': username, 'password': password},
            REMOTE_ADDR=ip,
        )


# Actual configs start here
class BasicAuthTestConfig(HeadlessMixin, Returns429Mixin):

    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_401_UNAUTHORIZED

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ):
        password = PASSWORD if use_correct_credential else f'{PASSWORD}bad'
        credentials = base64.b64encode(
            bytes(f'{username}:{password}', 'utf-8')
        ).decode()
        return client.get(
            reverse('currentuser-detail'),
            HTTP_AUTHORIZATION=f'Basic {credentials}',
            REMOTE_ADDR=ip,
        )


class DigestAuthTestConfig(HeadlessMixin, Returns429Mixin):
    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_401_UNAUTHORIZED

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ):
        password = PASSWORD if use_correct_credential else f'{PASSWORD}bad'
        user = User.objects.get(username=username)
        user_profile, _ = UserProfile.objects.get_or_create(user=user)
        client = DigestClient()
        client.set_authorization(username, password, method='Digest')
        return client.get(reverse('form-list'), REMOTE_ADDR=ip)


class Oauth2TestConfig(HeadlessMixin, Returns429Mixin):
    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        response_data = response.json()
        assert response_data['error'] == 'invalid_grant'
        assert response_data['error_description'] == 'Invalid credentials given.'

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ):
        password = PASSWORD if use_correct_credential else f'{PASSWORD}bad'
        user = User.objects.get(username=username)
        oauth_client, _ = Application.objects.get_or_create(
            authorization_grant_type=Application.GRANT_PASSWORD,
            user=user,
            name='Test',
            client_type=Application.CLIENT_PUBLIC,
            client_secret='ClientSecret',
        )
        header_credentials = base64.b64encode(
            f'{oauth_client.client_id}:ClientSecret'.encode()
        ).decode()
        header = {'HTTP_AUTHORIZATION': f'Basic {header_credentials}'}
        request_data = {
            'username': username,
            'password': password,
            'grant_type': Application.GRANT_PASSWORD,
        }
        return client.post(
            reverse('oauth2_provider:token'),
            data=request_data,
            **header,
            REMOTE_ADDR=ip,
        )


class TemplatedLoginTestConfig(TemplatedLoginMixin):
    def assert_credential_failure(self, response):
        self.assert_failure(response, '__all__', 'username_password_mismatch')

    def assert_rate_limited(self, response):
        self.assert_failure(response, '__all__', 'too_many_login_attempts')

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        password = PASSWORD if use_correct_credential else f'{PASSWORD}bad'
        return self.login_with_password(client, username, ip, password)


class HeadlessLoginTestConfig(HeadlessLoginMixin):
    requires_cleanup = True

    def assert_credential_failure(self, response):
        self.assert_failure(response, 'username_password_mismatch')

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        password = PASSWORD if use_correct_credential else f'{PASSWORD}bad'
        return self.login_with_password(client, username, ip, password)


class HeadlessLoginWithMfaTestConfig(
    AllauthMfaMixin, HeadlessLoginMixin, RequiresPreLoginMixin
):
    url_name = 'headless:browser:mfa:authenticate'
    headless = True

    def assert_credential_failure(self, response):
        self.assert_failure(response, 'incorrect_code')


class TemplatedLoginWithMfaTestConfig(
    AllauthMfaMixin, TemplatedLoginMixin, RequiresPreLoginMixin
):
    url_name = 'mfa_authenticate'

    def assert_credential_failure(self, response):
        self.assert_failure(response, 'code', 'incorrect_code')

    def assert_rate_limited(self, response):
        self.assert_failure(response, 'code', 'too_many_login_attempts')


class ChangePasswordTestConfig(ChangePasswordMixin, HeadlessMixin, Returns429Mixin):
    stateless = True

    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert response.json()['current_password'] == ['Incorrect current password.']

    def assert_rate_limited(self, response):
        assert response.status_code == status.HTTP_429_TOO_MANY_REQUESTS

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        return self.make_request(client, username, ip, use_correct_credential)


class ChangePasswordMfaUserTestConfig(
    ChangePasswordMixin, HeadlessMixin, MfaMixin, Returns429Mixin
):
    stateless = True

    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert response.json()['mfa_code'] == ['Invalid code.']

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        return self.make_request(client, username, ip, use_correct_credential)


class AddEmailTestConfig(AddEmailAddressMixin, HeadlessMixin, Returns429Mixin):
    stateless = True

    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert response.json()['current_password'] == 'Incorrect current password.'

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        return self.make_request(client, username, ip, use_correct_credential)


class AddEmailMfaUserTestConfig(
    AddEmailAddressMixin, HeadlessMixin, MfaMixin, Returns429Mixin
):
    stateless = True

    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert response.json()['mfa_code'] == 'Invalid code.'

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        return self.make_request(client, username, ip, use_correct_credential)


ALL_TEST_CONFIGS = [
    BasicAuthTestConfig,
    DigestAuthTestConfig,
    Oauth2TestConfig,
    HeadlessLoginTestConfig,
    TemplatedLoginTestConfig,
    HeadlessLoginWithMfaTestConfig,
    TemplatedLoginWithMfaTestConfig,
    ChangePasswordTestConfig,
    ChangePasswordMfaUserTestConfig,
    AddEmailTestConfig,
    AddEmailMfaUserTestConfig,
]
