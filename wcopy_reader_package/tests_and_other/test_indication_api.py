"""Тесты публичного API индикации и актуальных примеров работы с библиотекой."""
import io
import threading
import unittest
from contextlib import contextmanager, redirect_stdout
from unittest.mock import patch

import wcopy_reader as r
import examples.read_example
import examples.write_example
import examples.watch_example

class IndicationAPITests(unittest.TestCase):
    def test_independent_public_commands(self):
        session = r._Session(None, 2500)
        @contextmanager
        def opened(*args, **kwargs):
            yield session
        with patch.object(r, '_open_session', opened), \
                patch.object(session, 'exchange', return_value=b'\x90\x01') as exchange:
            self.assertEqual(r.set_led('green'), b'\x90\x01')
            self.assertEqual([c.args[0] for c in exchange.call_args_list],
                             [bytes.fromhex('FF 00 40 0E 04 00 00 00 00')])
            exchange.reset_mock()
            self.assertEqual(r.beep(), b'\x90\x01')
            self.assertEqual([c.args[0] for c in exchange.call_args_list],
                             [bytes.fromhex('FF 00 40 50 04 05 01 01 01')])

    def test_beep_duration_forwarded_with_initialize_and_response(self):
        session = r._Session(None, 5000)
        @contextmanager
        def opened(*args, **kwargs):
            yield session
        with patch.object(r, '_open_session', opened), \
                patch.object(session, 'exchange', return_value=b'\x90\x01') as exchange, \
                patch.object(session, 'initialize') as initialize:
            for t in (1, 3, 5, 10, 255):
                with self.subTest(t=t):
                    exchange.reset_mock()
                    self.assertEqual(r.beep(t=t, initialize=True, timeout_ms=5000), b'\x90\x01')
                    exchange.assert_called_once_with(bytes([255, 0, 64, 80, 4, t, 1, 1, 1]), 'feedback')
            self.assertEqual(initialize.call_count, 5)

    def test_invalid_beep_duration_never_opens_usb(self):
        with patch.object(r, '_open_session') as opened:
            for t in (0, -1, 256, True, False, 5.0, '5', None):
                with self.subTest(t=t), self.assertRaises(ValueError):
                    r.beep(t=t)
            opened.assert_not_called()

    def test_state_reporting_does_not_send_indication(self):
        stop = threading.Event()
        card = r.CardData(b'aaaa', b'\0'*16, b'\0\x04', 8)
        absent = r.NoCardError('absent', stage='poll')
        sequence = iter([absent, card, card, absent, absent])
        def read(**kwargs):
            try:
                value = next(sequence)
            except StopIteration:
                stop.set()
                raise r.ReaderTimeoutError('end', stage='poll')
            if isinstance(value, Exception):
                raise value
            return value
        with patch.object(r, 'read_card', side_effect=read), \
                patch.object(r, 'set_reader_feedback') as feedback, \
                patch.object(r, 'set_led') as led, patch.object(r, 'beep') as beep:
            events = list(r.watch_cards(stop=stop, interval=0.00001, report_state=True))
        states = [e for e in events if isinstance(e, r.CardState)]
        self.assertEqual(states, [r.CardState(False), r.CardState(True, True),
                                 r.CardState(True), r.CardState(True), r.CardState(False)])
        self.assertEqual(len([e for e in events if isinstance(e, r.CardPresented)]), 1)
        feedback.assert_not_called()
        led.assert_not_called()
        beep.assert_not_called()


class ExampleTests(unittest.TestCase):
    def run_single(self, module, method, argv, *, result=None, failure=None):
        with patch('sys.argv', argv), \
                patch('builtins.input', return_value=''), \
                patch.object(module, method, return_value=result, side_effect=failure) as operation, \
                patch.object(module, 'close_readers', return_value=True) as close, \
                patch.object(module, 'beep', create=True) as beep, \
                patch.object(module, 'set_led', create=True) as led, \
                patch.object(module, 'set_reader_feedback', create=True) as feedback, \
                redirect_stdout(io.StringIO()) as output:
            status = module.main()
        close.assert_called_once_with()
        beep.assert_not_called()
        led.assert_not_called()
        feedback.assert_not_called()
        return status, operation, output.getvalue()

    def test_read_example_uses_automatic_feedback_and_preserves_zero(self):
        for card_id in (0, 555):
            with self.subTest(card_id=card_id):
                status, read, output = self.run_single(
                    examples.read_example, 'read_card_number',
                    ['read_example.py'], result=card_id)
                self.assertEqual(status, 0)
                self.assertEqual(output.strip(), str(card_id))
                read.assert_called_once_with(auto_feedback=True)

    def test_read_example_no_feedback_flag(self):
        status, read, _ = self.run_single(
            examples.read_example, 'read_card_number',
            ['read_example.py', '--no-feedback'], result=555)
        self.assertEqual(status, 0)
        read.assert_called_once_with(auto_feedback=False)

    def test_read_example_handles_absence_and_reader_errors(self):
        for failure, message in (
            (r.NoCardError('absent', stage='poll'), 'Карта не приложена'),
            (r.ReaderTimeoutError('timeout', stage='read'), 'READER_TIMEOUT read timeout'),
        ):
            with self.subTest(failure=failure):
                status, read, output = self.run_single(
                    examples.read_example, 'read_card_number',
                    ['read_example.py'], failure=failure)
                self.assertEqual(status, 1)
                self.assertIn(message, output)
                read.assert_called_once_with(auto_feedback=True)

    def test_read_example_interrupted(self):
        status, read, output = self.run_single(
            examples.read_example, 'read_card_number',
            ['read_example.py'], failure=KeyboardInterrupt())
        self.assertEqual(status, 130)
        self.assertIn('Чтение отменено', output)
        read.assert_called_once_with(auto_feedback=True)

    def run_write(self, *, failure=None, args=()):
        return self.run_single(
            examples.write_example, 'write_card_number',
            ['write_example.py', '555', *args], result=555, failure=failure)

    def test_write_example_uses_automatic_feedback_after_verified_write(self):
        status, write, output = self.run_write()
        self.assertEqual(status, 0)
        write.assert_called_once_with(555, auto_feedback=True)
        self.assertIn('УСПЕХ: записан ID 555', output)

    def test_write_flags_disable_automatic_feedback(self):
        for flag in ('--no-beep', '--no-feedback'):
            with self.subTest(flag=flag):
                status, write, _ = self.run_write(args=(flag,))
                self.assertEqual(status, 0)
                write.assert_called_once_with(555, auto_feedback=False)

    def test_write_example_failed_verification_reports_uncertain_result(self):
        status, write, output = self.run_write(
            failure=r.VerificationError('mismatch', stage='verify'))
        self.assertEqual(status, 1)
        write.assert_called_once_with(555, auto_feedback=True)
        self.assertIn('Успех записи не подтверждён', output)
        self.assertIn('Данные карты уже могли измениться', output)
        self.assertNotIn('УСПЕХ:', output)

    def test_write_example_rejects_out_of_range_before_io(self):
        for number in ('-1', '18446744073709551616'):
            with self.subTest(number=number):
                status, write, output = self.run_single(
                    examples.write_example, 'write_card_number',
                    ['write_example.py', number])
                self.assertEqual(status, 2)
                self.assertIn('Некорректный ID', output)
                write.assert_not_called()

    def test_write_example_interrupted(self):
        status, write, output = self.run_write(failure=KeyboardInterrupt())
        self.assertEqual(status, 130)
        self.assertIn('Операция прервана', output)
        write.assert_called_once_with(555, auto_feedback=True)

    def test_watch_example_uses_library_feedback_and_releases_reader(self):
        card = r.CardData(b'aaaa', b'\0'*15+b'\x01', b'\0\x04', 8)
        error = r.CardReadError('read failed', stage='read')
        for flags, sound, auto_feedback in (
            ((), True, True),
            (('--beep',), True, True),
            (('--no-beep',), False, True),
            (('--no-feedback',), True, False),
            (('--no-beep', '--no-feedback'), False, False),
        ):
            with self.subTest(flags=flags), \
                    patch('sys.argv', ['watch_example.py', *flags]), \
                    patch.object(examples.watch_example, 'watch_cards',
                                 return_value=iter([r.CardPresented(card), r.CardError(error)])) as watch, \
                    patch.object(examples.watch_example, 'close_readers', return_value=True) as close, \
                    patch.object(examples.watch_example, 'beep', create=True) as beep, \
                    patch.object(examples.watch_example, 'set_led', create=True) as led, \
                    patch.object(examples.watch_example, 'set_reader_feedback', create=True) as feedback, \
                    patch.object(examples.watch_example.logging, 'basicConfig'), \
                    patch.object(examples.watch_example.logging, 'shutdown') as shutdown, \
                    self.assertLogs('watch', level='INFO') as logs:
                examples.watch_example.main()
            watch.assert_called_once()
            stop = watch.call_args.kwargs['stop']
            self.assertIsInstance(stop, threading.Event)
            self.assertTrue(stop.is_set())
            watch.assert_called_once_with(stop=stop, interval=0.1, read_attempts=3,
                                          sound=sound, auto_feedback=auto_feedback)
            close.assert_called_once_with()
            shutdown.assert_called_once_with()
            beep.assert_not_called()
            led.assert_not_called()
            feedback.assert_not_called()
            self.assertTrue(any('число=1' in line for line in logs.output))
            self.assertTrue(any('CARD_READ_FAILED' in line for line in logs.output))

    def test_watch_worker_releases_reader_on_exception(self):
        stop = threading.Event()
        with patch.object(examples.watch_example, 'watch_cards',
                          side_effect=RuntimeError('unexpected')) as watch, \
                patch.object(examples.watch_example, 'close_readers', return_value=True) as close:
            with self.assertRaisesRegex(RuntimeError, 'unexpected'):
                examples.watch_example.reader_loop(stop)
        watch.assert_called_once_with(stop=stop, interval=0.1, read_attempts=3,
                                      sound=True, auto_feedback=True)
        close.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
