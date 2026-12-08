#!/usr/bin/env bash
# AMQP on RabbitMQ: admin / password.

. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

start_container mq 5672 -e RABBITMQ_DEFAULT_USER=admin -e RABBITMQ_DEFAULT_PASS=password rabbitmq:alpine
# From the log: a rabbitmq-diagnostics run before the broker has written its
# Erlang cookie creates the cookie as root, and the broker then cannot start.
wait_log mq 'started TCP listener on .*:5672'
addr="$(container_addr mq)"

run_bruter amqp -t "$addr" -u "$USERNAMES" -p "$PASSWORDS"
expect_only "[amqp] $addr [admin] [password]"
