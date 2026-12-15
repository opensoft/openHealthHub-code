<?php
// Mirror the release's API rewrite for the isolated TLS front end.
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$routes = [
    'GET' => ['.well-known/openid-configuration', 'authorize', 'provider/login', 'scope-authorize-confirm'],
    'POST' => ['registration', 'login', 'device/code', 'token'],
];
$prefix = '/oauth2/default/';
if (str_starts_with($path, $prefix)
    && in_array(substr($path, strlen($prefix)), $routes[$_SERVER['REQUEST_METHOD']] ?? [], true)) {
    $_SERVER['HTTPS'] = 'on';
    $_SERVER['SERVER_PORT'] = '9443';
    $_SERVER['SCRIPT_NAME'] = '/oauth2/authorize.php';
    $_SERVER['SCRIPT_FILENAME'] = getcwd() . '/oauth2/authorize.php';
    $_REQUEST['_REWRITE_COMMAND'] = $_GET['_REWRITE_COMMAND'] = substr($path, strlen('/oauth2/'));
    chdir('oauth2');
    require_once 'authorize.php';
    exit;
}
if ($_SERVER['REQUEST_METHOD'] !== 'GET' || !preg_match('~^/apis/default/fhir/(metadata|(Patient|Encounter|Condition|Provenance)/[a-zA-Z0-9.-]{1,64})$~D', $path)) {
    http_response_code(404);
    exit;
}
$_SERVER['HTTPS'] = 'on';
$_SERVER['SERVER_PORT'] = '9443';
$_SERVER['SCRIPT_NAME'] = '/apis/dispatch.php';
$_SERVER['SCRIPT_FILENAME'] = getcwd() . '/apis/dispatch.php';
$_REQUEST['_REWRITE_COMMAND'] = $_GET['_REWRITE_COMMAND'] = substr($path, strlen('/apis/'));
chdir('apis');
require_once 'dispatch.php';
