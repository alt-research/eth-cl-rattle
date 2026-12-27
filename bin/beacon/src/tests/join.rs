use crate::join::{keep_beginning, node_key, save_groups};
use crate::network::Random;
use std::os::unix::fs::PermissionsExt;

#[test]
fn more_columns_are_noted_for_a_restart() {
    let folder = std::env::temp_dir().join(format!("beginning-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let folder = folder.to_str().unwrap();
    let path = format!("{folder}/beginning.txt");
    let root = format!("0x{}", "ab".repeat(32));
    std::fs::write(&path, format!("1700000000 {root} 0 3 7\n")).unwrap();

    keep_beginning(folder, 14, &[1, 3, 7, 9]).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text, format!("1700000000 {root} 14 1 3 7 9\n"));

    std::fs::remove_file(&path).unwrap();
    assert!(keep_beginning(folder, 14, &[1]).is_err());
    std::fs::remove_dir(folder).unwrap();
}

/// A crash soon after a file was written can leave it empty, if it wasn't synced. The node's own
/// key is then made again, and a start doesn't need anyone's help.
#[test]
fn an_empty_key_of_the_folder_is_made_again() {
    let folder = std::env::temp_dir().join(format!("node-key-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let folder = folder.to_str().unwrap();
    let path = format!("{folder}/node.key");
    let mut random = Random::new().unwrap();

    let key = node_key(&path, true, &mut random).unwrap();
    assert_eq!(node_key(&path, true, &mut random).unwrap(), key);
    let rights = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(rights & 0o777, 0o600);
    assert!(!std::path::Path::new(&format!("{path}.part")).exists());

    std::fs::write(&path, b"").unwrap();
    let new = node_key(&path, true, &mut random).unwrap();
    assert_ne!(new, key);
    assert_eq!(node_key(&path, true, &mut random).unwrap(), new);
    // One that the user names stays as it is.
    std::fs::write(&path, b"").unwrap();
    assert!(node_key(&path, false, &mut random).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"");

    save_groups(folder, 12).unwrap();
    let text = std::fs::read_to_string(format!("{folder}/custody.txt")).unwrap();
    assert_eq!(text, "12\n");
    std::fs::remove_dir_all(folder).unwrap();
}
