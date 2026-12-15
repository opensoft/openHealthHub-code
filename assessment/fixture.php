<?php
// CLI controller only. No patient or clinician state is returned to the reader.
declare(strict_types=1);
require 'vendor/autoload.php';
require 'version.php';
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
    echo 'installed';
    exit;
}

// Use the release's bin/console CLI bootstrap for the disposable fixture writer.
$_GET['site'] = 'default';
$ignoreAuth = true;
$sessionAllowWrite = true;
$oeGlobals = require 'interface/globals.php';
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
        'pc_catid' => 5, 'class_code' => 'AMB', 'provider_id' => 1,
        'user' => 'fixtureadmin', 'group' => 'Default', 'facility_id' => 1,
        'date' => date('Y-m-d H:i:s'),
    ]);
    if (!$visit->hasData()) {
        exit(24);
    }
    $encounter = $visit->getFirstDataResult()['euuid'];
    $subjects[] = ['patient' => $uuid, 'visit' => $encounter, 'login' => $login,
                   'password' => $password, 'email' => $email];
}
echo json_encode($subjects, JSON_THROW_ON_ERROR);
