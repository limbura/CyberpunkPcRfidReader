"""Однократное чтение card_id. Запуск: python examples/read_example.py [--debug]."""
import argparse
import logging
import sys
from pathlib import Path

# Добавляем основную папку проекта в пути поиска модулей.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from wcopy_reader import read_card_number, NoCardError, RFIDError, close_readers


def main():
    parser = argparse.ArgumentParser(description="Однократное чтение card_id")
    parser.add_argument("--debug", action="store_true", help="показывать USB-пакеты")
    parser.add_argument("--no-feedback", action="store_true",
                        help="отключить автоматическую индикацию библиотеки")
    args = parser.parse_args()
    if args.debug:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s %(message)s")

    try:
        input("Закройте nfcPro, приложите одну карту и нажмите Enter: ")
        # По умолчанию индикацией управляет сама библиотека.
        card_id = read_card_number(auto_feedback=not args.no_feedback)
        print(card_id)
        # 0 — допустимый результат API; приложение игроков проверяет его отдельно.
        return 0
    except NoCardError:
        print("Карта не приложена, приложи карту")
        return 1
    except RFIDError as error:
        print(error.code, error.stage, str(error))
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nЧтение отменено.")
        return 130
    finally:
        if not close_readers():
            print("Не удалось полностью освободить считыватель.", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
