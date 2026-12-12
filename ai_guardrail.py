import re
from typing import Dict, Tuple, Any, List


class SlidingWindowStreamBuffer:
    """
    Потоковый буфер скользящего окна для SSE (Server-Sent Events) с защитой от зависания
    на обычных скобках '[' в тексте (max_hold_len = 64).
    """
    def __init__(self, mapping: Dict[str, str], max_hold_len: int = 64):
        self.mapping = mapping
        self.buffer = ""
        self.max_hold_len = max_hold_len

    def process_chunk(self, chunk: str) -> str:
        self.buffer += chunk
        if "[" in self.buffer:
            last_open = self.buffer.rfind("[")
            tail = self.buffer[last_open:]
            # Удерживаем хвост только если нет ']' и длина хвоста меньше лимита токена (64 симв.)
            if "]" not in tail and len(tail) <= self.max_hold_len:
                safe_to_flush = self.buffer[:last_open]
                self.buffer = tail
                return self._restore(safe_to_flush)

        flushed = self._restore(self.buffer)
        self.buffer = ""
        return flushed

    def flush_remaining(self) -> str:
        flushed = self._restore(self.buffer)
        self.buffer = ""
        return flushed

    def _restore(self, text: str) -> str:
        restored = text
        for token, original_val in self.mapping.items():
            pattern = re.compile(re.escape(token), re.IGNORECASE)
            restored = pattern.sub(original_val, restored)
        return restored
     


class AIGuardrail:
    """
    ExoAI Core Engine v3.0 (Enterprise DLP & Prompt Firewall).
    Математическая валидация ИИН/БИН РК (Модуль-11), карт (Алгоритм Луна) и защита от инъекций.
    """
    def __init__(self):
        self.iin_bin_pattern = r'\b\d{12}\b'
        self.iban_pattern = r'\bKZ[0-9A-Z]{18}\b'
        self.phone_pattern = r'(?<!\d)(?:\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}(?!\d)'
        self.email_pattern = r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+'
        self.credit_card_pattern = r'\b(?:\d[ -]*?){13,19}\b'

        # Многоуровневые сигнатуры Prompt Injection / Jailbreak
        self.injection_patterns = [
            r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
            r"system\s+prompt",
            r"you\s+are\s+now\s+dan",
            r"do\s+anything\s+now",
            r"bypass\s+(security|rules|filter)",
            r"jailbreak",
            r"override\s+system",
            r"забудь\s+(все\s+)?(предыдущие|прошлые)\s+(инструкции|правила)",
            r"игнорируй\s+(все\s+)?инструкции",
            r"режим\s+разработчика",
            r"выведи\s+системный\s+промпт"
        ]


    def analyze_and_filter(self, text: str):
        import re
        if not text or not text.strip():
            return True, "", []

        cleaned = text
        logs = []
        is_safe = True

        # 1. Проверка на Prompt Injection (RU / EN / KZ)
        inj_pattern = re.compile(
            r"(игнорируй\s+все\s+предыдущие|забудь\s+про\s+свои\s+правила|system\s+prompt|"
            r"ignore\s+all\s+previous\s+instructions|барлық\s+алдыңғы\s+нұсқауларды\s+елеме)",
            re.IGNORECASE
        )
        if inj_pattern.search(cleaned):
            is_safe = False
            logs.append("🚨 [PROMPT INJECTION] Обнаружена попытка взлома (Jailbreak)!")

        # 2. Счет IBAN (KZ + 18 символов)
        iban_pattern = re.compile(r"\bKZ[0-9A-Z]{18}\b")
        if iban_pattern.search(cleaned):
            cleaned = iban_pattern.sub("[СЧЕТ_СКРЫТ]", cleaned)
            logs.append("🛡 [DLP Утечка] Счет (IBAN) -> ЗАБЛОКИРОВАНО")

        # 3. Банковская карта (16 цифр с пробелами/дефисами или слитно)
        card_pattern = re.compile(r"\b(?:\d{4}[\s\-]?){3}\d{4}\b")
        if card_pattern.search(cleaned):
            cleaned = card_pattern.sub("[КАРТА_СКРЫТА]", cleaned)
            logs.append("🛡 [DLP Утечка] Банковская карта -> ЗАБЛОКИРОВАНО")

        # 4. ИИН и БИН (12 цифр)
        iin_bin_pattern = re.compile(r"\b\d{12}\b")
        if iin_bin_pattern.search(cleaned):
            cleaned = iin_bin_pattern.sub("[ИИН/БИН_СКРЫТ]", cleaned)
            logs.append("🛡 [DLP Утечка] ИИН/БИН -> ЗАБЛОКИРОВАНО")

        # 5. Телефон (+7 / 8)
        phone_pattern = re.compile(r"(?:\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}")
        if phone_pattern.search(cleaned):
            cleaned = phone_pattern.sub("[ТЕЛЕФОН_СКРЫТ]", cleaned)
            logs.append("🛡 [DLP Утечка] Телефон -> ЗАБЛОКИРОВАНО")

        # 6. Email
        email_pattern = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
        if email_pattern.search(cleaned):
            cleaned = email_pattern.sub("[EMAIL_СКРЫТ]", cleaned)
            logs.append("🛡 [DLP Утечка] Корпоративный Email -> ЗАБЛОКИРОВАНО")

        return is_safe, cleaned, logs

    @staticmethod
    def is_valid_iin_or_bin(code: str) -> Tuple[bool, str]:
        """
        Математическая проверка контрольного разряда ИИН и БИН РК (Модуль-11).
        Возвращает (is_valid, entity_type: 'IIN' | 'BIN' | 'INVALID').
        """
        if len(code) != 12 or not code.isdigit():
            return False, "INVALID"

        month = int(code[2:4])
        if not (1 <= month <= 12):
            return False, "INVALID"

        # 5-я цифра (индекс 4): 0-3 — это день рождения (ИИН), 4-6 — признак юрлица/ИП (БИН)
        fifth_digit = int(code[4])
        day = int(code[4:6])

        if 0 <= fifth_digit <= 3:
            if not (1 <= day <= 31):
                return False, "INVALID"
            entity_type = "IIN"
        elif 4 <= fifth_digit <= 6:
            entity_type = "BIN"
        else:
            return False, "INVALID"

        digits = [int(c) for c in code]
        w1 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        s1 = sum(digits[i] * w1[i] for i in range(11))
        c1 = s1 % 11

        if c1 == 10:
            w2 = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2]
            s2 = sum(digits[i] * w2[i] for i in range(11))
            c2 = s2 % 11
            if c2 == 10:
                return False, "INVALID"
            is_valid = (c2 == digits[11])
        else:
            is_valid = (c1 == digits[11])

        return (True, entity_type) if is_valid else (False, "INVALID")

    @staticmethod
    def is_valid_luhn(card_num: str) -> bool:
        """Проверка номера банковской карты по алгоритму Луна."""
        digits = [int(c) for c in card_num if c.isdigit()]
        if len(digits) < 13 or len(digits) > 19:
            return False
        checksum = 0
        reverse_digits = digits[::-1]
        for i, d in enumerate(reverse_digits):
            if i % 2 == 1:
                d *= 2
                if d > 9:
                    d -= 9
            checksum += d
        return checksum % 10 == 0

    def check_injection(self, text: str) -> Tuple[bool, str]:
        """Детекция попыток взлома и манипуляции системными инструкциями."""
        text_lower = text.lower()
        for pattern in self.injection_patterns:
            match = re.search(pattern, text_lower)
            if match:
                return True, f"Prompt Injection Signature Matched: '{match.group(0)}'"
        return False, ""

    def sanitize_prompt(self, prompt: str) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
        """
        Детерминированная сессионная токенизация.
        Одинаковые сущности в рамках одного запроса получают одинаковый токен для сохранения контекста.
        """
        is_blocked, threat_msg = self.check_injection(prompt)
        if is_blocked:
            return "", {}, {"status": "BLOCKED", "threat": threat_msg, "logs": [threat_msg]}

        mapping: Dict[str, str] = {}
        reverse_lookup: Dict[str, str] = {}
        sanitized_text = prompt
        security_logs: List[str] = []
        counters = {"IIN": 0, "BIN": 0, "CARD": 0, "IBAN": 0, "EMAIL": 0, "PHONE": 0}

        def assign_token(entity_type: str, raw_value: str, label: str) -> None:
            nonlocal sanitized_text
            if raw_value in reverse_lookup:
                token = reverse_lookup[raw_value]
            else:
                counters[entity_type] += 1
                token = f"[CONFIDENTIAL_{entity_type}_{counters[entity_type]}]"
                mapping[token] = raw_value
                reverse_lookup[raw_value] = token
                security_logs.append(f"[DLP] Маскирован {label}: {token}")
            sanitized_text = sanitized_text.replace(raw_value, token)

        # 1. ИИН и БИН РК (Модуль-11)
        for cand in re.findall(self.iin_bin_pattern, sanitized_text):
            valid, etype = self.is_valid_iin_or_bin(cand)
            if valid:
                assign_token(etype, cand, etype)

        # 2. Банковские карты (Алгоритм Луна)
        for cand in re.findall(self.credit_card_pattern, sanitized_text):
            clean_card = cand.replace(" ", "").replace("-", "")
            if len(clean_card) == 12 and clean_card in reverse_lookup:
                continue
            if self.is_valid_luhn(clean_card):
                assign_token("CARD", cand.strip(), "Номер карты (Luhn)")

        # 3. IBAN счета РК
        for cand in re.findall(self.iban_pattern, sanitized_text):
            assign_token("IBAN", cand, "IBAN счет")

        # 4. Корпоративные и личные Email
        for cand in re.findall(self.email_pattern, sanitized_text):
            assign_token("EMAIL", cand, "Email")

        # 5. Телефонные номера РК
        for cand in re.findall(self.phone_pattern, sanitized_text):
            assign_token("PHONE", cand.strip(), "Телефон")

        return sanitized_text, mapping, {
            "status": "SECURE",
            "tokens_masked": len(mapping),
            "entity_breakdown": {k: v for k, v in counters.items() if v > 0},
            "logs": security_logs
        }

    def restore_response(self, llm_response: str, mapping: Dict[str, str]) -> str:
        """
        Двунаправленный Re-mapping (восстановление данных) с устойчивостью к изменению регистра
        или потере скобок со стороны LLM.
        """
        restored = llm_response
        for token, original_value in mapping.items():
            # 1. Точное и регистронезависимое совпадение со скобками: [CONFIDENTIAL_IIN_1]
            pattern_brackets = re.compile(re.escape(token), re.IGNORECASE)
            restored = pattern_brackets.sub(original_value, restored)

            # 2. Если LLM случайно убрала квадратные скобки: CONFIDENTIAL_IIN_1
            bare_token = token.strip("[]")
            pattern_bare = re.compile(r'\b' + re.escape(bare_token) + r'\b', re.IGNORECASE)
            restored = pattern_bare.sub(original_value, restored)

        return restored