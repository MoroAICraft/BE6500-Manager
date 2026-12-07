"""v90 activation diagnostics: strictly offline; no router, live POST or local listener.

The tested interface must not retain response bodies, admin tokens or user data,
must not automatically repeat failed activation attempts, and must preserve the
ability to confirm an opened SSH port even after the endpoint returns an error.
"""
from __future__ import annotations

import threading
import unittest
from urllib import error
from unittest.mock import Mock, patch

from be6500.core import Identity, SafetyError
from be6500.router import (
    RouterWeb, AmbiguousActivationError, ActivationReply,
    classify_activation_body,
)
from be6500 import stage


class BodyClassification(unittest.TestCase):
    def test_application_success_is_not_ssh_success(self):
        for raw in ('{"code":0,"msg":"ok"}', '{"code":"0"}'):
            with self.subTest(raw=raw):
                reply = classify_activation_body(raw)
                self.assertEqual(reply.kind, 'reported_ok')
                self.assertEqual(reply.device_code, 0)

    def test_application_refusals_are_only_numeric_metadata(self):
        for raw, code in (('{"code":401,"msg":"password=PRIVATE"}', 401),
                          ('{"code":-1,"stok":"SECRET"}', -1),
                          ('{"code":"-102"}', -102)):
            with self.subTest(code=code):
                report = classify_activation_body(raw)
                self.assertEqual(report.kind, 'device_refused')
                self.assertEqual(report.device_code, code)
                self.assertNotIn('PRIVATE', repr(report))
                self.assertNotIn('SECRET', repr(report))

    def test_unclassified_and_hostile_text_are_not_retained(self):
        for raw in ('', '<html>stok=SECRET</html>', '{"msg":"SECRET"}',
                    '{"code":true,"secret":"SECRET"}', '["SECRET"]',
                    '{"code":"0; SECRET"}', 'x' * (256 * 1024 + 1)):
            with self.subTest(prefix=raw[:12]):
                result = classify_activation_body(raw)
                self.assertEqual(result, ActivationReply('unclassified'))
                self.assertNotIn('SECRET', repr(result))


class RouterPost(unittest.TestCase):
    def web(self):
        web = RouterWeb('192.168.0.1')
        web.identity = Identity('RN02', '1.0.64')
        web.scheme = 'http'
        web.token = 'PRIVATE_ADMIN_TOKEN'
        return web

    def request(self, response):
        web = self.web()
        with patch.object(web, 'recheck') as recheck, \
             patch.object(web, '_fetch', side_effect=response if isinstance(response, BaseException) else None,
                          return_value=None if isinstance(response, BaseException) else response) as fetch:
            result = web.activate_request('PRIVATE_STAGE_PAYLOAD')
            recheck.assert_called_once_with()
            fetch.assert_called_once()
            self.assertEqual(fetch.call_args.args[1].count('PRIVATE_ADMIN_TOKEN'), 1)
            return result

    def test_http_code_is_not_confused_with_transport(self):
        for status in (301, 401, 403, 404, 500):
            with self.subTest(status=status):
                exception = error.HTTPError('http://192.168.0.1/stok=PRIVATE',
                                            status, 'PRIVATE_BODY', None, None)
                result = self.request(exception)
                self.assertEqual(result, ActivationReply('http_refused', http_status=status))
                self.assertNotIn('PRIVATE', repr(result))

    def test_http_200_with_json_refusal(self):
        self.assertEqual(self.request('{"code":-3,"msg":"stok=PRIVATE"}'),
                         ActivationReply('device_refused', device_code=-3))

    def test_transport_timeout_remains_ambiguous_without_leak(self):
        web = self.web()
        with patch.object(web, 'recheck'), \
             patch.object(web, '_fetch', side_effect=error.URLError('stok=PRIVATE')):
            with self.assertRaises(AmbiguousActivationError) as found:
                web.activate_request('SECRET')
        self.assertNotIn('PRIVATE', str(found.exception))
        self.assertNotIn('SECRET', str(found.exception))

    def test_no_retry_after_transport_failure(self):
        web = self.web()
        with patch.object(web, 'recheck'), \
             patch.object(web, '_fetch', side_effect=TimeoutError('PRIVATE')) as fetch:
            with self.assertRaises(AmbiguousActivationError):
                web.activate_request('PRIVATE')
            fetch.assert_called_once()


class FakeServer:
    def __init__(self):
        self.payload = 'PRIVATE_ONE_TIME_PATH'
        self.requested = threading.Event()
        self.downloaded = threading.Event()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class SafePolling(unittest.TestCase):
    def run_failure(self, reply, *, requested=False, downloaded=False, transport=False):
        fake = FakeServer()
        if requested:
            fake.requested.set()
        if downloaded:
            fake.downloaded.set()
        web = Mock()
        web.ip = '192.168.0.1'
        web.activate_request = Mock(
            side_effect=AmbiguousActivationError('SECRET') if transport else None,
            return_value=reply)
        log = []
        # The monotonic mock advances beyond the observation window. No delay
        # and no access to the actual network or user's Windows Firewall.
        with patch.object(stage, 'StageServer', return_value=fake), \
             patch.object(stage, 'tcp_open', return_value=False) as port, \
             patch.object(stage.time, 'monotonic', side_effect=[0, 36]), \
             patch.object(stage.time, 'sleep') as sleep:
            with self.assertRaises(SafetyError) as raised:
                stage.activate(web, log.append, threading.Event())
            web.activate_request.assert_called_once_with(fake.payload)
            port.assert_called_once_with(web.ip)
            sleep.assert_not_called()
        return str(raised.exception), '\n'.join(log)

    def test_http_rejection_is_specific_and_secret_free(self):
        message, log = self.run_failure(ActivationReply('http_refused', http_status=403))
        self.assertIn('HTTP 403', message)
        self.assertIn('Обратное подключение:', log)
        self.assertNotIn('PRIVATE', log)
        self.assertNotIn('SECRET', message)
        self.assertNotIn('брандмауэр', message.lower())

    def test_application_refusal_is_specific(self):
        message, log = self.run_failure(ActivationReply('device_refused', device_code=-5))
        self.assertIn('код -5', message)
        self.assertIn('код -5', log)
        self.assertNotIn('PRIVATE', log)

    def test_successful_web_report_is_not_ssh(self):
        message, log = self.run_failure(ActivationReply('reported_ok', device_code=0))
        self.assertIn('SSH не открылся', message)
        self.assertIn('SSH ещё не подтверждён', log)

    def test_transport_failure_does_not_blame_firewall(self):
        message, log = self.run_failure(None, transport=True)
        self.assertIn('сбоем', message)
        self.assertIn('не различены', message)
        self.assertIn('HTTP-код не получен', log)

    def test_reverse_get_but_incomplete_transfer(self):
        _, log = self.run_failure(ActivationReply('unclassified'), requested=True)
        self.assertIn('передача не завершена', log)

    def test_completed_transfer_but_no_ssh(self):
        message, log = self.run_failure(ActivationReply('reported_ok'), requested=True, downloaded=True)
        self.assertIn('Служебный файл был передан', message)
        self.assertIn('одноразовый файл передан', log)

    def test_ssh_observation_wins_even_after_http_refusal(self):
        fake = FakeServer()
        web = Mock()
        web.ip = '192.168.0.1'
        web.activate_request.return_value = ActivationReply('http_refused', http_status=403)
        log = []
        with patch.object(stage, 'StageServer', return_value=fake), \
             patch.object(stage, 'tcp_open', side_effect=[False, True]) as port, \
             patch.object(stage.time, 'monotonic', side_effect=[0, 0]), \
             patch.object(stage.time, 'sleep') as sleep:
            self.assertTrue(stage.activate(web, log.append, threading.Event()))
            web.activate_request.assert_called_once()
            self.assertEqual(port.call_count, 2)
            sleep.assert_not_called()
        self.assertIn('SSH-порт 22 открылся', '\n'.join(log))

    def test_aborted_before_any_http_request(self):
        web = Mock()
        web.ip = '192.168.0.1'
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(SafetyError):
            stage.activate(web, lambda *_: None, cancel)
        web.activate_request.assert_not_called()


if __name__ == '__main__':
    unittest.main()
