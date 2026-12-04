Describe 'Bruny Windows installer' {
    It $env:BRUNY_INSTALL_TEST_CASE {
        & $env:BRUNY_INSTALL_TEST_SCRIPT -RunCase
    }
}
