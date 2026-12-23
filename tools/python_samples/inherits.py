"""Plugins of the user's own that verify the way built-in ones do."""
import re

from detect_secrets.plugins import aws
from detect_secrets.plugins import slack
from detect_secrets.plugins import stripe


class OwnStripe(stripe.StripeDetector):
    secret_type = 'Own Stripe'
    denylist = (re.compile(r'\b[a-z0-9]{32}\b|sk_live_[0-9a-zA-Z]{24}'),)


class OwnSlack(slack.SlackDetector):
    secret_type = 'Own Slack'


class OwnAws(aws.AWSKeyDetector):
    secret_type = 'Own AWS'
