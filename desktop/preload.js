// The only bridge between the page and the desktop: one function, no Node access in the page.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('afvure', { pickFolder: () => ipcRenderer.invoke('pick-folder') });
