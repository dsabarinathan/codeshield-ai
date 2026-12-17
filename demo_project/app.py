"""Fictional signup workflow for static review. No external services."""
import logging

DEBUG = True


def record_signup(email, team_size, history=[]):
    logging.info("Signup from %s", email)
    try:
        history.append(int(team_size))
    except Exception:
        pass
    return len(history)
