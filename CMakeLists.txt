cmake_minimum_required(VERSION 3.10)
project(FutaModels)

set(CMAKE_CXX_STANDARD 17)

add_library(${PROJECT_NAME} SHARED 
    main.cpp
    imgui/imgui.cpp
    imgui/imgui_demo.cpp
    imgui/imgui_draw.cpp
    imgui/imgui_tables.cpp
    imgui/imgui_widgets.cpp
    imgui/backends/imgui_impl_win32.cpp
    imgui/backends/imgui_impl_dx11.cpp
)

target_include_directories(${PROJECT_NAME} PRIVATE 
    ${CMAKE_CURRENT_SOURCE_DIR}/imgui 
    ${CMAKE_CURRENT_SOURCE_DIR}/minhook/include
)

target_link_libraries(${PROJECT_NAME} 
    ${CMAKE_CURRENT_SOURCE_DIR}/minhook/lib/libMinHook.x64.lib
    d3d11.lib
)

# 强制 MSVC 使用 UTF-8 编码读取源码并输出字符串
if (MSVC)
    target_compile_options(${PROJECT_NAME} PRIVATE "/utf-8")
endif()
