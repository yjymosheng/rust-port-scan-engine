pub mod common {
    use nix::unistd::getuid;

    pub fn check_permission() -> bool {
        getuid().is_root()
    }
}
