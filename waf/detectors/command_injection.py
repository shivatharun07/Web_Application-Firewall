import re

class CommandInjectionDetector:

    def __init__(self, enabled=True):

        self.name = "Command Injection"
        self.enabled = enabled

        self.patterns = [
            r";\s*ls",
            r";\s*cat",
            r";\s*whoami",
            r";\s*pwd",
            r"&&",
            r"\|\|",
            r"\|",
            r"`.*?`",
            r"\$\(.*?\)",
            r"/bin/sh",
            r"/bin/bash"
        ]

    def analyze_request(self, request):

        if not self.enabled:
            return False, None

        data = ""

        data += str(request.args)
        data += str(request.form)

        try:
            data += request.get_data(as_text=True)
        except:
            pass

        for pattern in self.patterns:

            if re.search(pattern, data, re.IGNORECASE):
                return True, pattern

        return False, None

    def get_patterns(self):
        return self.patterns