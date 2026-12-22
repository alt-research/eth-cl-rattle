use crate::join::keep_beginning;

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
