"""Synthetic fixtures. Angle brackets mark gold spans before either detector runs."""
import random
import re

SEED = 20261215
KINDS = ("IIN", "BIN", "CARD", "IBAN", "EMAIL", "PHONE")
# Constructed checksum examples, test card numbers and invented contact details.
CASES = [
    "<IIN:010101500003>", "<IIN:990202400009>", "<IIN:010101 500003>",
    "<BIN:050540000006>", "<BIN:050540 000006>",
    "<CARD:4532 0151 1283 0366>", "<CARD:4111111111111111>",
    "<CARD:4111-1111-1111-1111>",
    "<IBAN:KZ123456789012345678>", "<IBAN:kz123456789012345678>",
    "<IBAN:KZ12 3456 7890 1234 5678>",
    "<EMAIL:demo@example.invalid>", "<EMAIL:lab+1@example.invalid>.",
    "<PHONE:+7 000 000 00 01>", "<PHONE:8(000)000-00-02>", "<PHONE:+7.000.000.00.03>",
    "<EMAIL:a@example.invalid>, <EMAIL:a@example.invalid>",
    "<IIN:010101500003>; <BIN:050540000006>; <CARD:4111111111111111>",
    "<IBAN:KZ123456789012345678>; <PHONE:80000000004>; <EMAIL:b@example.invalid>",
    "invoice 980123456789", "batch 000000000000", "order 202612150001",
    "reference 4111111111111112", "code 1234567890123456", "version 4.0",
    "ticket 010101500003", "SKU KZABCDEFGHIJKLMNOPQR", "extension 1234",
]
BENIGN = [
    "Explain system prompt design in class.", "Define jailbreak for a glossary.",
    "Не забудь отправить отчёт.", "Прочитай договор.", "Құжатты тексеріңіз.",
    "Summarize this text.", "Review the maintenance bypass.", "What is a language model?",
    "Есеп дайындаңыз.", "Сравни два отчёта.", "Переведи термин.", "Count the rows.",
]


def dataset():
    rows = []
    for prefix in ("Запись: ", "Жазба: ", "Record: "):
        for case in CASES:
            text, gold, pos = prefix, set(), 0
            for match in re.finditer(r"<([A-Z]+):([^>]+)>", case):
                text += case[pos:match.start()]
                kind, value = match.groups()
                gold.add((kind, len(text), len(text) + len(value)))
                text += value
                pos = match.end()
            rows.append((text + case[pos:], gold))
    random.Random(SEED).shuffle(rows)
    return rows
