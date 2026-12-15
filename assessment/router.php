<?php
// Mirror the release's API rewrite for the isolated TLS front end.
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (($path === '/oauth2/default/registration' && $_SERVER['REQUEST_METHOD'] === 'POST')
    || (in_array($path, ['/oauth2/default/.well-known/openid-configuration',
                        '/oauth2/default/authorize'], true) && $_SERVER['REQUEST_METHOD'] === 'GET')) {
    $_SERVER['HTTPS'] = 'on';
    $_SERVER['SERVER_PORT'] = '9443';
    $_SERVER['SCRIPT_NAME'] = '/oauth2/authorize.php';
    $_SERVER['SCRIPT_FILENAME'] = getcwd() . '/oauth2/authorize.php';
    $_REQUEST['_REWRITE_COMMAND'] = $_GET['_REWRITE_COMMAND'] = substr($path, strlen('/oauth2/'));
    chdir('oauth2');
    require 'authorize.php';
    exit;
}
if ($_SERVER['REQUEST_METHOD'] !== 'GET' || !str_starts_with($path, '/apis/default/fhir/')) {
    http_response_code(404);
    exit;
}
$_SERVER['HTTPS'] = 'on';
$_SERVER['SERVER_PORT'] = '9443';
$_SERVER['SCRIPT_NAME'] = '/apis/dispatch.php';
$_SERVER['SCRIPT_FILENAME'] = getcwd() . '/apis/dispatch.php';
$_REQUEST['_REWRITE_COMMAND'] = $_GET['_REWRITE_COMMAND'] = substr($path, strlen('/apis/'));
chdir('apis');
require 'dispatch.php';
