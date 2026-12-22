<?php
  $comment = $_POST['comment'];
  // Assuming a simple database insertion without sanitization
  $query = "INSERT INTO comments (content) VALUES ('$comment')";
  mysqli_query($conn, $query);
  header('Location: view_comments.php');
?>
