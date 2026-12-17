"""Corrected signup example for the offline comparison."""
import logging

DEBUG = False


def record_signup(email, team_size, history=None):
    if history is None:
        history = []
    try:
        size = int(team_size)
    except (TypeError, ValueError) as exc:
        raise ValueError("Team size must be a whole number.") from exc
    history.append(size)
    logging.info("Signup recorded")
    return len(history)
