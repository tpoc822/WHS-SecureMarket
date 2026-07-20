// [보안] 서버가 보낸 데이터를 innerHTML이 아닌 textContent로 렌더링 (DOM XSS 방지)
(function () {
  var form = document.getElementById('chat-form');
  if (!form) return;
  var room = form.dataset.room;
  var box = document.getElementById('chat-box');
  var input = document.getElementById('chat-input');
  var socket = io();

  socket.on('connect', function () {
    socket.emit('join', { room: room });
  });

  socket.on('receive_message', function (data) {
    if (data.room !== room) return;
    var div = document.createElement('div');
    div.className = 'chat-msg';
    var name = document.createElement('strong');
    name.textContent = data.username;          // XSS-safe
    div.appendChild(name);
    div.appendChild(document.createTextNode(': ' + data.message)); // XSS-safe
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
  });

  socket.on('error_message', function (data) {
    var div = document.createElement('div');
    div.className = 'chat-msg';
    div.style.color = '#e74c3c';
    div.textContent = data.error;
    box.appendChild(div);
  });

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    var msg = input.value.trim();
    if (!msg || msg.length > 500) return;
    socket.emit('send_message', { room: room, message: msg });
    input.value = '';
  });

  box.scrollTop = box.scrollHeight;
})();
