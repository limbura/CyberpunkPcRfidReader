"""Пример фонового опроса карт через watch_cards(). Остановка: Ctrl+C."""
import argparse
import logging
import sys
from pathlib import Path
from threading import Event, Thread

# Добавляем основную папку проекта в пути поиска модулей.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from wcopy_reader import watch_cards, CardPresented, CardError, close_readers


def reader_loop(stop, *, sound=True, auto_feedback=True):
    log = logging.getLogger('watch')
    try:
        # Индикацией управляет сама библиотека.
        for event in watch_cards(
            stop=stop,
            interval=0.1,
            read_attempts=3,
            sound=sound,
            auto_feedback=auto_feedback,
        ):
            if isinstance(event, CardPresented):
                card_id = event.number
                # Здесь передать card_id приложению.
                log.info('Новая карта: UID=%s, число=%s', event.uid.hex(' ').upper(), card_id)
            elif isinstance(event, CardError):
                error = event.error
                log.error('Ошибка: %s; этап=%s; %s', error.code, error.stage, error)
    finally:
        if not close_readers():
            log.warning('Не удалось полностью освободить считыватель.')


def main():
    parser = argparse.ArgumentParser(description="Фоновое чтение карт с автоматической индикацией")
    parser.add_argument('--debug', action='store_true')
    parser.add_argument('--log-file', metavar='PATH', help='Записать подробный UTF-8 журнал прямо в файл')
    sound_options = parser.add_mutually_exclusive_group()
    sound_options.add_argument('--no-beep', dest='sound', action='store_false',
                               help='Отключить дополнительный автоматический писк Cyb; звуки прошивки сохраняются')
    sound_options.add_argument('--beep', dest='sound', action='store_true',
                               help='Включить дополнительный автоматический писк Cyb (по умолчанию)')
    parser.set_defaults(sound=True)
    parser.add_argument('--no-feedback', action='store_true',
                        help='Отключить автоматическую индикацию библиотеки; звуки прошивки могут сохраняться')
    args = parser.parse_args()

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.DEBUG if args.debug else logging.INFO)
    handlers = [console]
    if args.log_file:
        file_handler = logging.FileHandler(args.log_file, mode='w', encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)
        handlers.append(file_handler)
    logging.basicConfig(level=logging.DEBUG if args.debug or args.log_file else logging.INFO,
                        handlers=handlers, format='%(asctime)s.%(msecs)03d %(levelname)s:%(name)s:%(message)s',
                        datefmt='%H:%M:%S', force=True)

    log = logging.getLogger('watch')
    log.info('Закройте nfcPro. Прикладывайте карты. Остановка: Ctrl+C.')
    log.info('Режим: auto_feedback=%s, дополнительный писк Cyb=%s',
             not args.no_feedback, args.sound and not args.no_feedback)

    stop = Event()
    reader_thread = Thread(target=reader_loop, args=(stop,),
                           kwargs={'sound': args.sound, 'auto_feedback': not args.no_feedback})
    reader_thread.start()
    try:
        # Здесь выполняется основная программа. В консольном примере
        # просто ждём Ctrl+C или завершения рабочего потока.
        while reader_thread.is_alive():
            stop.wait(0.2)
    except KeyboardInterrupt:
        log.info('Остановка наблюдения...')
    finally:
        stop.set()
        reader_thread.join()
        log.info('Наблюдение остановлено.')
        logging.shutdown()


if __name__ == '__main__':
    main()
