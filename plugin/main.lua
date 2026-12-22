local ButtonDialog = require("ui/widget/buttondialog")
local DataStorage = require("datastorage")
local InfoMessage = require("ui/widget/infomessage")
local QRMessage = require("ui/widget/qrmessage")
local Screen = require("device").screen
local UIManager = require("ui/uimanager")
local WidgetContainer = require("ui/widget/container/widgetcontainer")
local json = require("json")
local lfs = require("libs/libkoreader-lfs")
local ffiutil = require("ffi/util")

local plugin_path = debug.getinfo(1, "S").source:sub(2):match("^(.*)/[^/]+$")
local plugin_dir = ffiutil.realpath(plugin_path) or plugin_path
local data_root = ffiutil.realpath(DataStorage:getDataDir()) or DataStorage:getDataDir()
local data_dir = data_root .. "/audiobook-downloader"
local state_path = data_dir .. "/state.json"
local download_dir = "/mnt/us/Audiobooks"

local function shellQuote(value)
    return "'" .. value:gsub("'", "'\\''") .. "'"
end

local function readState()
    local file = io.open(state_path, "r")
    if not file then return nil end
    local text = file:read("*a")
    file:close()
    local ok, state = pcall(json.decode, text)
    if ok and type(state) == "table" then return state end
end

local function isRunning(state)
    if not state or not state.pid then return false end
    local pid = tonumber(state.pid)
    if not pid or pid < 2 or pid % 1 ~= 0 then return false end
    local file = io.open("/proc/" .. pid .. "/cmdline", "r")
    if not file then return false end
    local command = file:read("*a")
    file:close()
    return command:find("audiobook%-downloader") ~= nil
end

local Downloader = WidgetContainer:extend({ name = "audiobookdownloader" })

function Downloader:init()
    self.ui.menu:registerToMainMenu(self)
end

function Downloader:addToMainMenu(items)
    items.audiobookdownloader = {
        text = "Ink Transfer",
        sorting_hint = "tools",
        callback = function() self:showMenu() end,
    }
end

function Downloader:showStatus(attempt)
    local state = readState()
    if isRunning(state) and state.url and state.pin then
        local lines = {
            "Open on your phone or laptop:",
            state.url,
            "Code: " .. state.pin,
            state.message or "Ready",
        }
        local details = {}
        if state.progress and state.progress ~= "" then table.insert(details, state.progress) end
        if state.transferred and state.transferred ~= "" then table.insert(details, state.transferred) end
        if state.speed and state.speed ~= "" then table.insert(details, state.speed) end
        if state.eta and state.eta ~= "" then table.insert(details, "ETA " .. state.eta) end
        if #details > 0 then table.insert(lines, table.concat(details, " • ")) end
        if state.peers and state.peers ~= "" then table.insert(lines, "Peers: " .. state.peers) end
        if state.filename and state.filename ~= "" then table.insert(lines, "File: " .. state.filename) end
        local dialog
        dialog = ButtonDialog:new({
            title = table.concat(lines, "\n"),
            buttons = {
                {{ text = "Refresh status", callback = function()
                    UIManager:close(dialog)
                    self:showStatus()
                end }},
                {{ text = "Scan QR code", callback = function()
                    local size = Screen:scaleBySize(360)
                    UIManager:show(QRMessage:new({ text = state.url, width = size, height = size }))
                end }},
                {{ text = "Close", callback = function() UIManager:close(dialog) end }},
            },
        })
        UIManager:show(dialog)
    elseif attempt and attempt < 35 then
        UIManager:scheduleIn(1, function() self:showStatus(attempt + 1) end)
    else
        UIManager:show(InfoMessage:new({ text = (state and state.message) or "Could not start the downloader. Enable Wi-Fi, then try again." }))
    end
end

function Downloader:startReceiver()
    if isRunning(readState()) then self:showStatus(); return end
    lfs.mkdir(data_dir)
    lfs.mkdir(download_dir)
    local bin = plugin_dir .. "/bin/"
    local command = table.concat({ shellQuote(bin .. "audiobook-downloader"), "-kindle-firewall", "-provision-engine", "-bundled-engine", shellQuote(bin .. "aria2c"), "-state-dir", shellQuote(data_dir), "-download-dir", shellQuote(download_dir), "-aria2", shellQuote(data_dir .. "/bin/aria2c"), "-ca", shellQuote(bin .. "ca-bundle.crt") }, " ")
    os.execute("(" .. command .. " </dev/null >/dev/null 2>&1) &")
    self:showStatus(0)
end

function Downloader:stopReceiver()
    local state = readState()
    if not isRunning(state) then
        UIManager:show(InfoMessage:new({ text = "The downloader is stopped." }))
        return
    end
    local file = io.open(data_dir .. "/stop", "w")
    if file then
        file:write(state.pin or "")
        file:close()
        UIManager:show(InfoMessage:new({ text = "Stopping the receiver. An incomplete download is retained." }))
    else
        UIManager:show(InfoMessage:new({ text = "Could not stop the receiver." }))
    end
end

function Downloader:showMenu()
    local dialog
    dialog = ButtonDialog:new({
        title = "Ink Transfer",
        buttons = {
            {{ text = "Paste from phone or laptop", callback = function() UIManager:close(dialog); self:startReceiver() end }},
            {{ text = "Show receiver status", callback = function() UIManager:close(dialog); self:showStatus() end }},
            {{ text = "Stop receiver", callback = function() UIManager:close(dialog); self:stopReceiver() end }},
            {{ text = "Close", callback = function() UIManager:close(dialog) end }},
        },
    })
    UIManager:show(dialog)
end

return Downloader
