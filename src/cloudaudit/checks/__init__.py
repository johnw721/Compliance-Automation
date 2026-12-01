"""Built-in CIS checks. Importing this package registers every check.

One module per CIS section. To add a control: write a function in the right
module, decorate it with @check, and add a moto test in tests/.
"""

from cloudaudit.checks import iam, logging, networking, storage  # noqa: F401
