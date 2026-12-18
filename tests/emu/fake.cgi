#!/bin/sh
# Stand-in for a stock CGI program in the emulation: reports how it was called.
# The filter asks the real get.cgi whether the vendor session is alive
# (cmd=home_empty); that question goes to the real program, which runs
# without the switch drivers as far as its session check.
case "$0:$QUERY_STRING" in
*/get.cgi:cmd=home_empty) exec /sqfs/home/cgi.real.orig/get.cgi ;;
esac
echo ""
echo ""
echo "REAL $0 args=[$*] method=$REQUEST_METHOD query=$QUERY_STRING addr=$REMOTE_ADDR access=$ACCESS_TYPE up=$UP_STS"
echo "cookie=[$HTTP_COOKIE] origin=[$HTTP_ORIGIN] host=[$HTTP_HOST] ctype=[$CONTENT_TYPE] clen=[$CONTENT_LENGTH]"
# The body is also kept as it came, for checks from outside the tree.
case "$REQUEST_METHOD" in POST) cat > /tmp/last-body; echo "body=[$(cat /tmp/last-body)]" ;; esac
