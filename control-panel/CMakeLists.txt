cmake_minimum_required(VERSION 3.17)
project(dns_control_panel VERSION 0.1.15 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 6.2 REQUIRED COMPONENTS Widgets Network DBus)
find_package(LibArchive REQUIRED)
find_package(ZLIB REQUIRED)
find_package(tomlplusplus 3.4 CONFIG REQUIRED)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
qt_add_executable(dns-control-panel
    main.cpp
    mainwindow.cpp
    mainwindow.h
    integrationcard.cpp
    integrationcard.h
    integrationbackup.cpp
    integrationbackup.h
    archivecard.cpp
    archivecard.h
    changelogdialog.cpp
    changelogdialog.h
    configcheckcard.cpp
    configcheckcard.h
    downloadextraction.cpp
    downloadextraction.h
    configdraftdialog.cpp
    configdraftdialog.h
    configdraftio.cpp
    configdraftio.h
    configsettings.cpp
    configsettings.h
    dnscryptlisteners.cpp
    dnscryptlisteners.h
    portcheck.cpp
    portcheck.h
    portcheckcard.cpp
    portcheckcard.h
    releasecard.cpp
    releasecard.h
    releaseasset.cpp
    releaseasset.h
    signatureverify.cpp
    signatureverify.h
    trustedkeys.qrc
    appicon.qrc
    versioncard.cpp
    versioncard.h
    servicecard.cpp
    servicecard.h
    servicebackend.cpp
    servicebackend.h
    servicestatus.cpp
    servicestatus.h
)
target_link_libraries(dns-control-panel PRIVATE Qt6::Widgets Qt6::Network Qt6::DBus LibArchive::LibArchive tomlplusplus::tomlplusplus)
target_compile_definitions(dns-control-panel PRIVATE DNS_CONTROL_PANEL_VERSION="${PROJECT_VERSION}")

qt_add_executable(dns-archive-inspector
    archiveinspector_main.cpp
    archiveinspect.cpp
    archiveinspect.h
    signatureverify.cpp
    signatureverify.h
    trustedkeys.qrc
    servicebackend.h
    servicestatus.h
)
target_link_libraries(dns-archive-inspector PRIVATE Qt6::Core LibArchive::LibArchive ZLIB::ZLIB)

add_executable(dns-config-sandbox configcheck_sandbox.cpp configcheckfilter.cpp configcheckfilter.h)

add_executable(dns-control-helper dnscontrolhelper.cpp archiveinspect.cpp archiveinspect.h
    signatureverify.cpp signatureverify.h trustedkeys.qrc configcompatibility.cpp configcompatibility.h
    configinputs.cpp configinputs.h configvalidator.cpp configvalidator.h configtransaction.cpp configtransaction.h
    portcheck.cpp portcheck.h dnscryptlisteners.cpp dnscryptlisteners.h configcheckfilter.cpp configcheckfilter.h)
target_link_libraries(dns-control-helper PRIVATE Qt6::Core Qt6::Network LibArchive::LibArchive ZLIB::ZLIB tomlplusplus::tomlplusplus)
install(TARGETS dns-control-panel dns-archive-inspector dns-config-sandbox RUNTIME DESTINATION bin)
install(TARGETS dns-control-helper RUNTIME DESTINATION libexec)

include(CTest)
if(BUILD_TESTING)
    find_package(Qt6 6.2 REQUIRED COMPONENTS Test)
    add_executable(configvalidator-fixture tests/configvalidator_fixture.cpp)
    qt_add_executable(config-validator-test
        configvalidator.cpp configvalidator.h configcheckfilter.cpp configcheckfilter.h
        tests/configvalidator_test.cpp)
    target_include_directories(config-validator-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(config-validator-test PRIVATE Qt6::Test)
    add_dependencies(config-validator-test configvalidator-fixture dns-archive-inspector)
    add_test(NAME config-validator COMMAND config-validator-test)
    qt_add_executable(config-compatibility-test
        configcompatibility.cpp configcompatibility.h tests/configcompatibility_test.cpp)
    target_include_directories(config-compatibility-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(config-compatibility-test PRIVATE Qt6::Test tomlplusplus::tomlplusplus)
    add_test(NAME config-compatibility COMMAND config-compatibility-test)
    qt_add_executable(config-inputs-test
        configinputs.cpp configinputs.h configvalidator.h tests/configinputs_test.cpp)
    target_include_directories(config-inputs-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(config-inputs-test PRIVATE Qt6::Test tomlplusplus::tomlplusplus)
    add_test(NAME config-inputs COMMAND config-inputs-test)
    qt_add_executable(config-transaction-test
        configtransaction.cpp configtransaction.h tests/configtransaction_test.cpp)
    target_include_directories(config-transaction-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(config-transaction-test PRIVATE Qt6::Test)
    add_test(NAME config-transaction COMMAND config-transaction-test)
    find_program(SH_EXECUTABLE sh)
    if(SH_EXECUTABLE)
        add_test(NAME apprun-script COMMAND ${SH_EXECUTABLE} -n
            ${CMAKE_CURRENT_SOURCE_DIR}/packaging/AppRun)
        add_test(NAME appimage-build-script COMMAND ${SH_EXECUTABLE} -n
            ${CMAKE_CURRENT_SOURCE_DIR}/packaging/build-appimage.sh)
    endif()
    qt_add_executable(service-status-test
        servicestatus.cpp
        servicestatus.h
        tests/servicestatus_test.cpp
    )
    target_include_directories(service-status-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(service-status-test PRIVATE Qt6::Test)
    add_test(NAME service-status COMMAND service-status-test)

    qt_add_executable(service-backend-test
        servicebackend.cpp
        servicebackend.h
        servicestatus.cpp
        servicestatus.h
        tests/servicebackend_test.cpp
    )
    target_include_directories(service-backend-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(service-backend-test PRIVATE Qt6::Test)
    add_test(NAME service-backend COMMAND service-backend-test)

    qt_add_executable(port-check-test
        portcheck.cpp
        portcheck.h
        tests/portcheck_test.cpp
    )
    target_include_directories(port-check-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(port-check-test PRIVATE Qt6::Test Qt6::Network)
    add_test(NAME port-check COMMAND port-check-test)

    qt_add_executable(dnscrypt-listeners-test
        dnscryptlisteners.cpp
        dnscryptlisteners.h
        tests/dnscryptlisteners_test.cpp
    )
    target_include_directories(dnscrypt-listeners-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(dnscrypt-listeners-test PRIVATE Qt6::Test Qt6::Network tomlplusplus::tomlplusplus)
    add_test(NAME dnscrypt-listeners COMMAND dnscrypt-listeners-test)

    qt_add_executable(config-draft-io-test
        configdraftio.cpp
        configdraftio.h
        tests/configdraftio_test.cpp
    )
    target_include_directories(config-draft-io-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(config-draft-io-test PRIVATE Qt6::Test)
    add_test(NAME config-draft-io COMMAND config-draft-io-test)

    qt_add_executable(download-extraction-test
        downloadextraction.cpp downloadextraction.h configdraftio.cpp configdraftio.h tests/downloadextraction_test.cpp)
    target_include_directories(download-extraction-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(download-extraction-test PRIVATE Qt6::Test LibArchive::LibArchive)
    add_dependencies(download-extraction-test dns-archive-inspector)
    add_test(NAME download-extraction COMMAND download-extraction-test)

    qt_add_executable(archive-inspection-test
        archiveinspect.cpp
        archiveinspect.h
        tests/archiveinspect_test.cpp
    )
    target_include_directories(archive-inspection-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(archive-inspection-test PRIVATE Qt6::Test LibArchive::LibArchive ZLIB::ZLIB)
    add_dependencies(archive-inspection-test dns-archive-inspector)
    add_test(NAME archive-inspection COMMAND archive-inspection-test)

    qt_add_executable(privileged-helper-test
        tests/privilegedhelper_test.cpp
    )
    target_include_directories(privileged-helper-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(privileged-helper-test PRIVATE Qt6::Test LibArchive::LibArchive)
    add_dependencies(privileged-helper-test dns-control-helper)
    add_test(NAME privileged-helper COMMAND privileged-helper-test)

    qt_add_executable(signature-verification-test
        signatureverify.cpp
        signatureverify.h
        trustedkeys.qrc
        tests/signatureverify_test.cpp
    )
    target_include_directories(signature-verification-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(signature-verification-test PRIVATE Qt6::Test LibArchive::LibArchive)
    add_test(NAME signature-verification COMMAND signature-verification-test)

    qt_add_executable(control-panel-ui-test
        mainwindow.cpp
        mainwindow.h
        integrationcard.cpp
        integrationcard.h
        integrationbackup.cpp
        integrationbackup.h
        archivecard.cpp
        archivecard.h
        changelogdialog.cpp
        changelogdialog.h
        configcheckcard.cpp
        configcheckcard.h
        downloadextraction.cpp
        downloadextraction.h
        configdraftdialog.cpp
        configdraftdialog.h
        configdraftio.cpp
        configdraftio.h
        configsettings.cpp
        configsettings.h
        dnscryptlisteners.cpp
        dnscryptlisteners.h
        portcheck.cpp
        portcheck.h
        portcheckcard.cpp
        portcheckcard.h
        releasecard.cpp
        releasecard.h
        releaseasset.cpp
        releaseasset.h
        signatureverify.cpp
        signatureverify.h
        trustedkeys.qrc
        appicon.qrc
        versioncard.cpp
        versioncard.h
        servicecard.cpp
        servicecard.h
        servicebackend.cpp
        servicebackend.h
        servicestatus.cpp
        servicestatus.h
        tests/ui_test.cpp
    )
    target_include_directories(control-panel-ui-test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(control-panel-ui-test PRIVATE Qt6::Widgets Qt6::Network Qt6::DBus Qt6::Test LibArchive::LibArchive tomlplusplus::tomlplusplus)
    target_compile_definitions(control-panel-ui-test PRIVATE DNS_CONTROL_PANEL_VERSION="${PROJECT_VERSION}")
    add_dependencies(control-panel-ui-test dns-control-panel dns-archive-inspector dns-config-sandbox)
    add_test(NAME control-panel-ui COMMAND control-panel-ui-test)
    set_tests_properties(control-panel-ui PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
endif()
