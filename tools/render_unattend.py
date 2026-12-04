#!/usr/bin/env python3
"""Render escaped, private Windows installation and Sysprep answer files."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import xml.etree.ElementTree as ET

NS = 'urn:schemas-microsoft-com:unattend'
WCM = 'http://schemas.microsoft.com/WMIConfig/2002/State'
ET.register_namespace('', NS)
ET.register_namespace('wcm', WCM)
PROFILE_DRIVERS = {
    'server2008r2': '2k8R2',
    'server2012r2': '2k12R2', 'server2016': '2k16',
    'server2019': '2k19', 'server2022': '2k22',
    'server2025': '2k25', 'windows11-insider': 'w11',
}
# Older Windows persists FirstLogonCommands in RunOnce, whose command data is
# limited to 260 characters even though the Unattend field permits 1024.
# Keep discovery bounded and log even when the seed has not mounted yet.
BOOTSTRAP_COMMAND = (
    'cmd.exe /d /c "(for /l %r in (1,1,60) do @(echo Scanning&'
    'for %d in (D E F G H I J K L M N O P Q R S T U V W X Y Z) do '
    '@if exist %d:\\Moxpack.cmd (call %d:\\Moxpack.cmd&exit /b)&'
    'timeout /t 2 /nobreak>nul)&exit /b 1)>C:\\Windows\\Temp\\Moxpack-launch.log 2>&1"'
)
assert len(BOOTSTRAP_COMMAND) <= 260


def element(parent, tag, value=None, **attributes):
    child = ET.SubElement(parent, '{%s}%s' % (NS, tag), attributes)
    if value is not None:
        child.text = str(value)
    return child


def component(settings, name):
    return element(settings, 'component', name=name,
                   processorArchitecture='amd64', publicKeyToken='31bf3856ad364e35',
                   language='neutral', versionScope='nonSxS')


def international(settings, winpe=False):
    obj = component(settings, 'Microsoft-Windows-International-Core' + ('-WinPE' if winpe else ''))
    if winpe:
        element(element(obj, 'SetupUILanguage'), 'UILanguage', 'en-US')
    element(obj, 'InputLocale', '0409:00000409')
    for field in ('SystemLocale', 'UILanguage', 'UserLocale'):
        element(obj, field, 'en-US')


def password_element(parent, name, password):
    obj = element(parent, name)
    element(obj, 'Value', password)
    element(obj, 'PlainText', 'true')


def shell_settings(settings, password, *, computer_name=None, initial=False, temporary_account=False, legacy2008=False):
    obj = component(settings, 'Microsoft-Windows-Shell-Setup')
    if computer_name is not None:
        element(obj, 'ComputerName', computer_name)
    element(obj, 'TimeZone', 'Pacific Standard Time')
    if settings.attrib['pass'] != 'oobeSystem':
        return obj
    oobe = element(obj, 'OOBE')
    keys = ('HideEULAPage', 'HideLocalAccountScreen', 'HideWirelessSetupInOOBE')
    if legacy2008:
        # The original SP1 Shell-Setup OOBEType schema has no such setting.
        # Including it makes Windows 6.1 reject the entire oobeSystem pass.
        keys = tuple(key for key in keys if key != 'HideLocalAccountScreen')
    else:
        keys += ('HideOEMRegistrationScreen', 'HideOnlineAccountScreens')
    for key in keys:
        element(oobe, key, 'true')
    if legacy2008:
        element(oobe, 'NetworkLocation', 'Work')
    element(oobe, 'ProtectYourPC', '1')
    accounts = element(obj, 'UserAccounts')
    password_element(accounts, 'AdministratorPassword', password)
    if temporary_account:
        # Client OOBE skips account creation only when Unattend creates an
        # account (or enables AutoLogon). First-boot SYSTEM cleanup removes this
        # marked temporary account after enabling the built-in Administrator.
        account = element(element(accounts, 'LocalAccounts'), 'LocalAccount',
                          **{'{%s}action' % WCM: 'add'})
        password_element(account, 'Password', 'Aa9!' + secrets.token_urlsafe(32))
        element(account, 'Description', 'Moxpack temporary unattended OOBE account')
        element(account, 'DisplayName', 'Moxpack temporary OOBE account')
        element(account, 'Group', 'Users')
        element(account, 'Name', 'moxpack-oobe')
    if initial:
        logon = element(obj, 'AutoLogon')
        password_element(logon, 'Password', password)
        element(logon, 'Username', 'Administrator')
        element(logon, 'Enabled', 'true')
        element(logon, 'LogonCount', '1')
        first = element(obj, 'FirstLogonCommands')
        command = element(first, 'SynchronousCommand', **{'{%s}action' % WCM: 'add'})
        element(command, 'Order', '1')
        element(command, 'Description', 'Initialize Moxpack build environment')
        element(command, 'CommandLine', BOOTSTRAP_COMMAND)
        element(command, 'RequiresUserInput', 'false')
    return obj


def deployment(settings):
    obj = component(settings, 'Microsoft-Windows-Deployment')
    commands = element(obj, 'RunSynchronous')
    command = element(commands, 'RunSynchronousCommand', **{'{%s}action' % WCM: 'add'})
    element(command, 'Order', '1')
    element(command, 'Path', 'cmd.exe /c net user Administrator /active:yes')
    element(command, 'Description', 'Enable the configured local Administrator account')
    element(command, 'WillReboot', 'Never')


def prevent_device_encryption(settings):
    obj = component(settings, 'Microsoft-Windows-SecureStartup-FilterDriver')
    element(obj, 'PreventDeviceEncryption', 'true')


def disk_configuration(setup, uefi):
    config = element(setup, 'DiskConfiguration')
    disk = element(config, 'Disk', **{'{%s}action' % WCM: 'add'})
    element(disk, 'DiskID', '0')
    element(disk, 'WillWipeDisk', 'true')
    creates = element(disk, 'CreatePartitions')
    partitions = [('EFI', 260), ('MSR', 128), ('Primary', None)] if uefi else [('Primary', 500), ('Primary', None)]
    for index, (kind, size) in enumerate(partitions, 1):
        part = element(creates, 'CreatePartition', **{'{%s}action' % WCM: 'add'})
        element(part, 'Order', index)
        element(part, 'Type', kind)
        element(part, 'Extend' if size is None else 'Size', 'true' if size is None else size)
    changes = element(disk, 'ModifyPartitions')
    for order, index in enumerate([1, len(partitions)], 1):
        part = element(changes, 'ModifyPartition', **{'{%s}action' % WCM: 'add'})
        element(part, 'Order', order)
        element(part, 'PartitionID', index)
        element(part, 'Format', 'FAT32' if uefi and index == 1 else 'NTFS')
        element(part, 'Label', 'System' if index == 1 else 'Windows')
        if index == 1 and not uefi:
            element(part, 'Active', 'true')
        if index == len(partitions):
            element(part, 'Letter', 'C')
    element(config, 'WillShowUI', 'OnError')
    return len(partitions)


def write_xml(root, path):
    tree = ET.ElementTree(root)
    if hasattr(ET, 'indent'):
        ET.indent(tree, space='  ')
    tree.write(path, encoding='utf-8', xml_declaration=True)
    path.chmod(0o600)


def render_unattend(profile, image_name, product_key, password, seed_dir):
    """Write answers/bootstrap.json; the caller adds scripts and patch packages.

    profile requires id; bios, virtio_folder and computer_name are optional.
    A blank product_key lets evaluation media install for an explicit, supported
    edition-conversion stage; final image verification must still reject Eval.
    """
    profile_id = profile['id']
    if profile_id not in PROFILE_DRIVERS:
        raise ValueError('Unsupported Windows profile: ' + profile_id)
    if not image_name or len(image_name) > 160:
        raise ValueError('An exact installation image name is required')
    if len(password) < 14 or any(ord(ch) < 32 for ch in password):
        raise ValueError('Administrator password must have at least 14 non-control characters')
    if product_key and not re.fullmatch(r'[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}', product_key):
        raise ValueError('Invalid Windows product key format')
    if profile_id == 'server2008r2' and not product_key:
        raise ValueError('Server 2008 R2 requires an edition-matching setup key for unattended clone OOBE')
    bios = profile.get('bios', 'ovmf')
    if bios not in ('ovmf', 'seabios'):
        raise ValueError('Unsupported firmware')
    driver = profile.get('virtio_folder', PROFILE_DRIVERS[profile_id])
    if driver not in set(PROFILE_DRIVERS.values()):
        raise ValueError('Unsupported VirtIO directory')
    computer_name = profile.get('computer_name', 'MOXPACK-BUILD')
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9-]{0,14}', computer_name):
        raise ValueError('Computer name must be 1-15 ASCII letters/digits/hyphens, starting with a letter')
    seed_dir = Path(seed_dir)
    seed_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in ('Autounattend.xml', 'final-unattend.xml', 'bootstrap.json'):
        if (seed_dir / name).is_symlink():
            raise ValueError('Refusing to overwrite symlink: ' + name)

    initial = ET.Element('{%s}unattend' % NS)
    winpe = element(initial, 'settings', **{'pass': 'windowsPE'})
    international(winpe, winpe=True)
    setup = component(winpe, 'Microsoft-Windows-Setup')
    if profile_id == 'windows11-insider':
        # Only the TPM check is exempted. Firmware, Secure Boot, CPU, memory,
        # and storage checks retain their normal installer behavior.
        command = element(element(setup, 'RunSynchronous'), 'RunSynchronousCommand',
                          **{'{%s}action' % WCM: 'add'})
        element(command, 'Order', '1')
        element(command, 'Description', 'Install the Insider template without a virtual TPM')
        element(command, 'Path', r'reg.exe add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f')
    target_partition = disk_configuration(setup, bios == 'ovmf')
    os_image = element(element(setup, 'ImageInstall'), 'OSImage')
    metadata = element(element(os_image, 'InstallFrom'), 'MetaData', **{'{%s}action' % WCM: 'add'})
    element(metadata, 'Key', '/IMAGE/NAME')
    element(metadata, 'Value', image_name)
    target = element(os_image, 'InstallTo')
    element(target, 'DiskID', '0')
    element(target, 'PartitionID', target_partition)
    element(os_image, 'WillShowUI', 'OnError')
    user = element(setup, 'UserData')
    key = element(user, 'ProductKey')
    if product_key:
        element(key, 'Key', product_key)
    element(key, 'WillShowUI', 'OnError')
    element(user, 'AcceptEula', 'true')
    element(user, 'FullName', 'Administrator')
    element(user, 'Organization', 'Moxpack')
    if profile_id == 'windows11-insider':
        prevent_device_encryption(element(initial, 'settings', **{'pass': 'offlineServicing'}))
    specialize = element(initial, 'settings', **{'pass': 'specialize'})
    shell_settings(specialize, password, computer_name=computer_name)
    deployment(specialize)
    oobe = element(initial, 'settings', **{'pass': 'oobeSystem'})
    international(oobe)
    shell_settings(oobe, password, initial=True, legacy2008=profile_id == 'server2008r2')

    final = ET.Element('{%s}unattend' % NS)
    specialize = element(final, 'settings', **{'pass': 'specialize'})
    final_shell = shell_settings(specialize, password, computer_name='*')
    if profile_id == 'server2008r2':
        # WindowsPE UserData selects the installation image. After Sysprep,
        # NT 6.1 also needs the key in Shell-Setup's specialize pass to avoid
        # the interactive product-key page. This does not prove activation.
        element(final_shell, 'ProductKey', product_key)
    deployment(specialize)
    if profile_id == 'windows11-insider':
        prevent_device_encryption(specialize)
    oobe = element(final, 'settings', **{'pass': 'oobeSystem'})
    international(oobe)
    shell_settings(oobe, password, temporary_account=profile_id == 'windows11-insider', legacy2008=profile_id == 'server2008r2')
    initial_path = seed_dir / 'Autounattend.xml'
    final_path = seed_dir / 'final-unattend.xml'
    write_xml(initial, initial_path)
    write_xml(final, final_path)
    config_path = seed_dir / 'bootstrap.json'
    configuration = {'schema_version': 1, 'profile_id': profile_id, 'virtio_folder': driver}
    if profile_id == 'windows11-insider':
        configuration['client_policy'] = {'virtual_tpm': False, 'bypass_tpm_check': True,
                                          'prevent_device_encryption': True, 'secure_boot': True}
    config_path.write_text(json.dumps(configuration, indent=2) + '\n', encoding='utf-8')
    config_path.chmod(0o600)
    return {'autounattend': str(initial_path), 'final_unattend': str(final_path), 'bootstrap_config': str(config_path)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, type=Path)
    parser.add_argument('--image-name', required=True)
    parser.add_argument('--product-key', default='')
    parser.add_argument('--seed-dir', required=True, type=Path)
    args = parser.parse_args()
    password = os.environ.get('MOXPACK_VM_PASSWORD', '')
    paths = render_unattend(json.loads(args.profile.read_text()), args.image_name, args.product_key, password, args.seed_dir)
    print(json.dumps(paths, indent=2))


if __name__ == '__main__':
    main()
