import abc
import base64

from allauth.account.adapter import get_adapter
from django.conf import settings
from django.urls import reverse
from django_digest.test import Client as DigestClient
from oauth2_provider.models import Application
from requests import Response
from rest_framework import status

from kobo.apps.accounts.mfa.tests.utils import get_mfa_code_for_user
from kobo.apps.kobo_auth.shortcuts import User
from kobo.apps.openrosa.apps.main.models import UserProfile

PASSWORD = 'a-Sufficiently-Long-Passphrase-42'


class RateLimitTestConfig(metaclass=abc.ABCMeta):
    @abc.abstractmethod
    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        pass


class MfaRateLimitedTestConfig(RateLimitTestConfig):
    url_name: str
    headless: bool

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        mfa_code = get_mfa_code_for_user(User.objects.get(username=username))
        if not use_correct_credential:
            mfa_code = str(int(mfa_code) + 1)
        headers = {'content_type': 'application/json'} if self.headless else {}
        return client.post(
            reverse(self.url_name), data={'code': mfa_code}, REMOTE_ADDR=ip, **headers
        )


class AuthenticationTestMixin:

    def assert_success(self, response, **kwargs):
        assert response.status_code == status.HTTP_200_OK

    def assert_rate_limited(self, response):
        assert response.status_code == status.HTTP_429_TOO_MANY_REQUESTS


class TemplatedLoginMixin:

    def login_with_password(self, client, username, ip, password):
        return client.post(
            reverse('kobo_login'),
            data={'login': username, 'password': password},
            REMOTE_ADDR=ip,
        )

    def assert_success(self, response, **kwargs):
        test_case = kwargs.pop('test_case')
        test_case.assertRedirects(
            response=response, expected_url=reverse(settings.LOGIN_REDIRECT_URL)
        )

    def assert_failure(self, response, field, allauth_error_code):
        form = response.context_data['form']
        assert not form.is_valid()
        errors = form.errors
        error_message = get_adapter().error_messages[allauth_error_code]
        assert errors[field] == [error_message]


class HeadlessLoginMixin:
    def login_with_password(self, client, username, ip, password):
        return client.post(
            reverse('headless:browser:account:login'),
            data={'username': username, 'password': password},
            REMOTE_ADDR=ip,
            content_type='application/json',
        )

    def assert_success(self, response, **kwargs):
        test_case = kwargs.pop('test_case')
        assert response.status_code == status.HTTP_200_OK
        # clear session information so we can retest the same endpoint without a 409
        test_case.client.logout()

    def assert_failure(self, response, allauth_error_code):
        assert response.status_code == 400
        assert response.json()['errors'][0]['code'] == allauth_error_code

    def assert_rate_limited(self, response):
        self.assert_failure(response, 'too_many_login_attempts')


class BasicAuthTestConfig(RateLimitTestConfig, AuthenticationTestMixin):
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

    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_401_UNAUTHORIZED


class DigestAuthTestConfig(RateLimitTestConfig, AuthenticationTestMixin):
    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ):
        password = PASSWORD if use_correct_credential else f'{PASSWORD}bad'
        user = User.objects.get(username=username)
        user_profile, _ = UserProfile.objects.get_or_create(user=user)
        client = DigestClient()
        client.set_authorization(username, password, method='Digest')
        return client.get(reverse('form-list'), REMOTE_ADDR=ip)

    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_401_UNAUTHORIZED


class Oauth2TestConfig(RateLimitTestConfig, AuthenticationTestMixin):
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

    def assert_credential_failure(self, response):
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        response_data = response.json()
        assert response_data['error'] == 'invalid_grant'
        assert response_data['error_description'] == 'Invalid credentials given.'


class TemplatedLoginTestConfig(RateLimitTestConfig, TemplatedLoginMixin):
    def assert_credential_failure(self, response):
        self.assert_failure(response, '__all__', 'username_password_mismatch')

    def assert_rate_limited(self, response):
        self.assert_failure(response, '__all__', 'too_many_login_attempts')

    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        password = PASSWORD if use_correct_credential else f'{PASSWORD}bad'
        return self.login_with_password(client, username, ip, password)


class HeadlessLoginTestConfig(RateLimitTestConfig, HeadlessLoginMixin):
    def request_with_rate_limited_credential(
        self, client, username, ip, use_correct_credential=True
    ) -> Response:
        password = PASSWORD if use_correct_credential else f'{PASSWORD}bad'
        return self.login_with_password(client, username, ip, password)

    def assert_credential_failure(self, response):
        self.assert_failure(response, 'username_password_mismatch')


class HeadlessLoginWithMfaTestConfig(MfaRateLimitedTestConfig, HeadlessLoginMixin):
    url_name = 'headless:browser:mfa:authenticate'
    headless = True

    def assert_credential_failure(self, response):
        self.assert_failure(response, 'incorrect_code')


class TemplatedLoginWithMfaTestConfig(MfaRateLimitedTestConfig, TemplatedLoginMixin):
    url_name = 'mfa_authenticate'
    headless = False

    def assert_credential_failure(self, response):
        self.assert_failure(response, 'code', 'incorrect_code')

    def assert_rate_limited(self, response):
        self.assert_failure(response, 'code', 'too_many_login_attempts')


ALL_TEST_CONFIGS = [
    BasicAuthTestConfig,
    DigestAuthTestConfig,
    Oauth2TestConfig,
    HeadlessLoginTestConfig,
    TemplatedLoginTestConfig,
    HeadlessLoginWithMfaTestConfig,
    TemplatedLoginWithMfaTestConfig,
]
