"""
Interactive prompts for BugScanX.
"""

import os
from typing import Any, Callable, List, Optional, Union

from InquirerPy import inquirer
from InquirerPy.base.control import Choice
from InquirerPy.validator import EmptyInputValidator, NumberValidator, PathValidator
from rich import print
from rich.console import Console

console = Console()


def get_input(
    message: str,
    input_type: str = "text",
    validators: Optional[Union[str, List[str], Callable]] = None,
    default: Any = None,
    mandatory: bool = True,
    instruction: str = "",
    multiselect: bool = False,
    choices: Optional[List[str]] = None,
    transformer: Optional[Callable] = None,
) -> Any:
    """
    Get user input with validation.

    Args:
        message: Prompt message
        input_type: Type of input (text, file, choice, number)
        validators: Validator(s) to apply
        default: Default value
        mandatory: Whether input is required
        instruction: Additional instruction text
        multiselect: Whether to allow multiple choices
        choices: List of choices for choice type
        transformer: Function to transform result

    Returns:
        User input value
    """
    # Build instruction text
    full_message = message
    if instruction:
        full_message += f" {instruction}"
    if default is not None:
        full_message += f" (default: {default})"

    # Determine validator
    if validators is None:
        validator = EmptyInputValidator() if mandatory else None
    elif isinstance(validators, str):
        if validators == "required":
            validator = EmptyInputValidator()
        elif validators == "file":
            validator = PathValidator(is_file=True, message="File not found")
        elif validators == "number":
            validator = NumberValidator(message="Invalid number")
        elif validators == "cidr":
            validator = CIDRValidator()
        else:
            validator = EmptyInputValidator() if mandatory else None
    elif isinstance(validators, list):
        validator = CompositeValidator(validators)
    else:
        validator = validators

    # Create prompt based on type
    if input_type == "choice":
        if multiselect:
            result = inquirer.checkbox(
                message=full_message,
                choices=[Choice(c, name=c) for c in (choices or [])],
                default=default,
                validate=validator,
                instruction=instruction or "Use space to select, enter to confirm",
            ).execute()
        else:
            result = inquirer.select(
                message=full_message,
                choices=[Choice(c, name=c) for c in (choices or [])],
                default=default,
                validate=validator,
            ).execute()
    elif input_type == "file":
        result = inquirer.filepath(
            message=full_message,
            default=default,
            validate=validator or PathValidator(is_file=True, message="File not found"),
            only_files=True,
        ).execute()
    elif input_type == "number":
        result = inquirer.number(
            message=full_message,
            default=default,
            validate=validator or NumberValidator(message="Invalid number"),
        ).execute()
    else:
        result = inquirer.text(
            message=full_message,
            default=default,
            validate=validator,
        ).execute()

    if transformer:
        result = transformer(result)

    return result


def get_confirm(message: str, default: bool = False) -> bool:
    """Get yes/no confirmation."""
    return inquirer.confirm(message=message, default=default).execute()


class CIDRValidator:
    """Validate CIDR notation."""

    def __call__(self, text: str) -> bool:
        import ipaddress
        text = text.strip()
        if not text:
            return False

        cidrs = [c.strip() for c in text.split(",")]
        for cidr in cidrs:
            if not cidr:
                continue
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                raise ValueError(f"Invalid CIDR: {cidr}")
        return True


class CompositeValidator:
    """Combine multiple validators."""

    def __init__(self, validators: List[Union[str, Callable]]):
        self.validators = []
        for v in validators:
            if isinstance(v, str):
                if v == "required":
                    self.validators.append(EmptyInputValidator())
                elif v == "file":
                    self.validators.append(PathValidator(is_file=True, message="File not found"))
                elif v == "number":
                    self.validators.append(NumberValidator(message="Invalid number"))
                elif v == "cidr":
                    self.validators.append(CIDRValidator())
            else:
                self.validators.append(v)

    def __call__(self, text: str) -> bool:
        for validator in self.validators:
            result = validator(text)
            if result is not True:
                raise ValueError(result if isinstance(result, str) else "Validation failed")
        return True


def clear_screen():
    """Clear terminal screen."""
    os.system('clear' if os.name == 'posix' else 'cls')


# Export for backward compatibility
VALIDATORS = {
    'required': EmptyInputValidator(),
    'file': PathValidator(is_file=True, message="File not found"),
    'number': NumberValidator(message="Invalid number"),
    'cidr': CIDRValidator(),
}
