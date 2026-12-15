<?php
// CLI controller only. No patient or clinician state is returned to the reader.
declare(strict_types=1);
const OHH_ORIGINAL_TITLE = 'Synthetic observation A';
const OHH_REVISED_TITLE = 'Synthetic observation B';
require_once 'vendor/autoload.php';
require_once 'version.php';
if (PHP_SAPI !== 'cli' || "$v_major.$v_minor.$v_patch" !== '8.6.0' || $v_tag !== '') {
    exit(21);
}
if ($argv[1] === 'install') {
    $settings = [
        'iuser' => 'fixtureadmin', 'iuname' => 'Controller', 'igroup' => 'Default',
        'iuserpass' => bin2hex(random_bytes(24)) . 'Z9!',
        'login' => 'fixturedb', 'pass' => bin2hex(random_bytes(24)) . 'Z9',
        'server' => 'localhost', 'loginhost' => 'localhost', 'port' => '3306',
        'root' => 'nobody', 'rootpass' => '', 'dbname' => 'fixture',
        'collate' => 'utf8mb4_general_ci', 'site' => 'default',
        'custom_globals' => json_encode([
            'portal_onsite_two_enable' => ['value' => '1'],
            'rest_fhir_api' => ['value' => '1'],
            'site_addr_oath' => ['value' => 'https://127.0.0.1:9443']
        ], JSON_THROW_ON_ERROR),
    ];
    $installer = new Installer($settings, OpenEMR\BC\ServiceContainer::getLogger());
    if (!$installer->quick_install()) {
        foreach (['connection','database','user','password','collation','dump','configuration','globals','privilege','access','GACL','file','insert'] as $index => $term) {
            if (stripos($installer->error_message, $term) !== false) {
                exit(60 + $index);
            }
        }
        exit(22);
    }
    if (!file_put_contents(__DIR__ . '/controller', $settings['iuserpass'])) {
        exit(26);
    }
    echo 'installed';
    exit;
}

// Use the release's bin/console CLI bootstrap for the disposable fixture writer.
$_GET['site'] = 'default';
$ignoreAuth = true;
$sessionAllowWrite = true;
$oeGlobals = require_once 'interface/globals.php';
require_once 'library/ESign/Api.php';
use OpenEMR\Common\Acl\AclMain;
use OpenEMR\Common\Uuid\UuidRegistry;

// Authenticate the test controller separately from the two public patient contexts.
$auth = new OpenEMR\Common\Auth\AuthUtils('api');
$password = file_get_contents(__DIR__ . '/controller');
if (!$auth->confirmPassword('fixtureadmin', $password)) {
    exit(41);
}
$actor = (int) $auth->getUserId();
if ($actor < 1 || !AclMain::aclCheckIssue('medical_problem', 'fixtureadmin')
    || !AclMain::aclCheckCore('encounters', 'auth_a', 'fixtureadmin')
    || !AclMain::aclCheckCore('admin', 'super', 'fixtureadmin')) {
    exit(42);
}
$issues = new OpenEMR\Services\PatientIssuesService();
$api = new ESign\Api();
function checkIssue(array $record, string $diagnosis, string $verification): void
{
    global $issues;
    $id = new OpenEMR\Services\Search\TokenSearchValue((string) $record['id']);
    $field = new OpenEMR\Services\Search\TokenSearchField('id', [$id]);
    $saved = $issues->search(['id' => $field])->getFirstDataResult();
    if (!$saved || $saved['title'] !== ($diagnosis === 'ICD10:R05.9' ? OHH_ORIGINAL_TITLE : OHH_REVISED_TITLE)
        || (int) $saved['pid'] !== (int) $record['pid']
        || $saved['type'] !== 'medical_problem' || $saved['diagnosis'] !== $diagnosis
        || !array_key_exists('verification', $saved) || (string) $saved['verification'] !== $verification) {
        exit(43);
    }
}

function checkSignature(int $encounter, bool $signed): void
{
    global $api, $actor;
    $signable = $api->createEncounterSignable($encounter);
    $rows = $signable->getSignatures();
    if (count($rows) !== (int) $signed || !$signable->getData()
        || ($signed && ((int) $rows[0]->getUid() !== $actor || !$rows[0]->verify()))) {
        exit(44);
    }
}

$action = $argv[1];
if ($action !== 'patients') {
    [$primary, $control] = json_decode(file_get_contents(__DIR__ . '/records'), true, flags: JSON_THROW_ON_ERROR);
    $enc = $primary['encounter'];
    $record = $primary['issue'];
    if ($action === 'revoke') {
        $client = stream_get_contents(STDIN);
        $grants = new OpenEMR\Services\TrustedUserService();
        $grant = $grants->getTrustedUser($client, $primary['subject']);
        $other = $grants->getTrustedUser($client, $control['subject']);
        if (!$grant || !$other || $grant['id'] === $other['id']) {
            exit(45);
        }
        $grants->deleteTrustedUserById($grant['id']);
        $remaining = $grants->getTrustedUser($client, $control['subject']);
        if ($grants->getTrustedUser($client, $primary['subject']) || !$remaining || $other['id'] !== $remaining['id']) {
            exit(46);
        }
    } elseif ($action === 'sign') {
        checkSignature($enc, false);
        if (!$api->sign($api->createEncounterSignable($enc), $actor, $api->lockEncounters())) {
            exit(47);
        }
        checkIssue($record, 'ICD10:R05.9', '');
    } else {
        if (!in_array($action, ['confirm', 'correct', 'withdraw'], true)) {
            exit(48);
        }
        [$before, $prior, $after, $status] = match ($action) {
            'confirm' => ['R05.9', '', 'R05.9', 'confirmed'],
            'correct' => ['R05.9', 'confirmed', 'R51.9', 'confirmed'],
            'withdraw' => ['R51.9', 'confirmed', 'R51.9', 'entered-in-error'],
        };
        checkIssue($record, 'ICD10:' . $before, $prior);
        $issues->updateIssue($record + [
            'title' => $after === 'R05.9' ? OHH_ORIGINAL_TITLE : OHH_REVISED_TITLE,
            'diagnosis' => 'ICD10:' . $after, 'verification' => $status, 'user' => 'fixtureadmin',
        ]);
        checkIssue($record, 'ICD10:' . $after, $status);
    }
    checkSignature($enc, true);
    checkSignature($control['encounter'], false);
    checkIssue($control['issue'], 'ICD10:R05.9', '');
    echo 'verified';
    exit;
}
$facilities = new OpenEMR\Services\FacilityService();
$sites = $facilities->getAll()->getData();
if (count($sites) !== 1 || (int) $sites[0]['id'] !== 3) {
    exit(50);
}
$facilities->update($sites[0]['uuid'], ['primary_business_entity' => 1]);
if (empty($facilities->getPrimaryBusinessEntity()['uuid'])) {
    exit(51);
}
$records = [];
$patients = new OpenEMR\Services\PatientService();
$encounters = new OpenEMR\Services\EncounterService();
$portal = new OpenEMR\Services\PatientAccessOnsiteService();
$subjects = [];
foreach (['Alpha', 'Bravo'] as $label) {
    $login = 'trial' . bin2hex(random_bytes(7));
    $email = $login . '@example.invalid';
    $password = 'S9!' . bin2hex(random_bytes(18));
    $patient = $patients->insert([
        'email' => $email, 'allow_patient_portal' => 'YES',
        'fname' => 'Synthetic', 'lname' => $label, 'sex' => 'Male', 'DOB' => '1990-01-01',
    ]);
    if (!$patient->hasData()) {
        exit(23);
    }
    $uuid = $patient->getFirstDataResult()['uuid'];
    $pid = $patient->getFirstDataResult()['pid'];
    // Use the same enrollment service as the source's portal account dialog.
    // Each disposable patient starts with a unique, generated final password.
    $portal->saveCredentials($pid, $password, $login, $login, 1);
    $visit = $encounters->insertEncounter($uuid, [
        'pc_catid' => 5, 'class_code' => 'AMB', 'provider_id' => $actor,
        'user' => 'fixtureadmin', 'group' => 'Default', 'facility_id' => 3,
        'date' => date('Y-m-d H:i:s'),
    ]);
    if (!$visit->hasData()) {
        exit(24);
    }
    $encounter = $visit->getFirstDataResult()['euuid'];
    $number = (int) $visit->getFirstDataResult()['encounter'];
    checkSignature($number, false);
    $issue = $issues->createIssue([
        'type' => 'medical_problem', 'pid' => $pid, 'title' => OHH_ORIGINAL_TITLE,
        'diagnosis' => 'ICD10:R05.9', 'activity' => 1, 'user' => 'fixtureadmin',
        'date' => date('Y-m-d H:i:s'), 'begdate' => date('Y-m-d'),
        'uuid' => UuidRegistry::getRegistryForTable('lists')->createUuid(),
    ]);
    $record = ['id' => $issue['id'], 'pid' => $pid, 'type' => 'medical_problem'];
    checkIssue($record, 'ICD10:R05.9', '');
    $link = $issues->linkIssueToEncounter((string) $pid, (string) $number, (string) $issue['id'], $actor);
    $records[] = ['subject' => $uuid, 'encounter' => $number, 'issue' => $record];
    $subjects[] = ['assertion' => UuidRegistry::uuidToString($link), 'patient' => $uuid, 'visit' => $encounter, 'login' => $login,
                   'password' => $password, 'email' => $email];
}
if (!file_put_contents(__DIR__ . '/records', json_encode($records, JSON_THROW_ON_ERROR))) {
    exit(49);
}
echo json_encode($subjects, JSON_THROW_ON_ERROR);
